#!/usr/bin/env python3
"""Приёмочные испытания собранного VectorClient в Linux."""

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import zipfile


PORT = 33333
LOGIN = "vc_accept"
HOST = "127.0.0.1"
MAX32 = 2 ** 31 - 1
MIN32 = -(2 ** 31)


def binary(*numbers):
    return struct.pack(f"<{len(numbers)}i", *numbers)


def vectors_to_bytes(vectors):
    return binary(len(vectors)) + b"".join(binary(len(row), *row) for row in vectors)


def sum_reference(vectors):
    sums = [sum(row) for row in vectors]
    if not all(MIN32 <= value <= MAX32 for value in sums):
        raise ValueError("Эталон выходит за диапазон int32_t")
    return " ".join(map(str, [len(sums), *sums])) + "\n"


def receive_exact(peer, length):
    data = bytearray()
    while len(data) < length:
        portion = peer.recv(min(4096, length - len(data)))
        if not portion:
            raise RuntimeError(f"Получено {len(data)} из {length} байт")
        data.extend(portion)
    return bytes(data)


@contextmanager
def protocol_server(password, vectors, mode):
    """Локальный проверочный сервер: сверяет протокол и возвращает заданные ответы."""
    events = []
    failures = []
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        listener.settimeout(4)
        listener.listen()

        def serve():
            try:
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(4)
                    msg = receive_exact(peer, len(LOGIN) + 56)
                    match = re.fullmatch(LOGIN.encode() + rb"([0-9A-F]{16})([0-9A-F]{40})", msg)
                    if not match:
                        raise RuntimeError("Неверная структура сообщения аутентификации")
                    salt, digest = match.groups()
                    expected = hashlib.sha1(salt + password.encode()).hexdigest().upper().encode()
                    if digest != expected:
                        raise RuntimeError("SHA-1 не совпал с независимым эталоном hashlib")
                    events.append("Формат AUTH и SHA-1 проверены; соль " + salt.decode())
                    if mode == "early-eof":
                        return
                    if mode == "short-auth":
                        peer.sendall(b"O")
                        return
                    if mode == "invalid-auth":
                        peer.sendall(b"NO")
                        return
                    peer.sendall(b"O")
                    time.sleep(0.06)
                    peer.sendall(b"K")
                    count = struct.unpack("<i", receive_exact(peer, 4))[0]
                    if count != len(vectors):
                        raise RuntimeError(f"Неверное количество векторов: {count}")
                    for row in vectors:
                        size = struct.unpack("<i", receive_exact(peer, 4))[0]
                        if size != len(row):
                            raise RuntimeError(f"Неверная длина вектора: {size}")
                        if receive_exact(peer, 4 * size) != binary(*row):
                            raise RuntimeError("Элементы вектора или порядок байтов отличаются")
                        reply = binary(sum(row))
                        if mode == "short-result":
                            peer.sendall(reply[:2])
                            events.append("Ответ намеренно оборван после двух байт")
                            return
                        for item in reply:
                            peer.sendall(bytes([item]))
                            time.sleep(0.025)
                    events.append(f"Получены и сверены {count} вектор(а), ответ разбит на байты")
                    if peer.recv(1):
                        raise RuntimeError("Лишние байты в конце обмена")
            except (OSError, RuntimeError) as error:
                failures.append(str(error))

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield listener.getsockname()[1], events
        finally:
            thread.join(timeout=5)
        if thread.is_alive() or failures:
            raise RuntimeError("Локальная проверка протокола: " + "; ".join(failures or ["тайм-аут"]))


@contextmanager
def official_server(path, work, artifacts):
    if path is None:
        yield None
        return
    with socket.socket() as probe:
        try:
            probe.bind((HOST, PORT))
        except OSError as error:
            raise RuntimeError(f"Перед запуском учебного сервера порт {PORT} должен быть свободен") from error
    server_dir = work / "official"
    server_dir.mkdir()
    executable = server_dir / "server_static"
    shutil.copyfile(path, executable)
    executable.chmod(0o700)
    args = ["./server_static", "-T", "int32_t", "-H", "SHA1", "-S", "client"]
    with (server_dir / "server.log").open("w+b") as output:
        proc = subprocess.Popen(args, cwd=server_dir, stdout=output, stderr=subprocess.STDOUT)
        try:
            time.sleep(0.35)
            if proc.poll() is not None:
                raise RuntimeError(f"Учебный сервер завершился при запуске с кодом {proc.returncode}")
            yield shlex.join(args)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            output.seek(0)
            raw_log = output.read().decode("utf-8", errors="replace")
            (artifacts / "server_static.log").write_text(f"$ {shlex.join(args)}\n" + raw_log,
                                                        encoding="utf-8")


def main(args):
    artifacts = args.artifacts.resolve()
    artifacts.mkdir(parents=True, exist_ok=True)
    fixture_dir = artifacts / "fixtures"
    fixture_dir.mkdir(exist_ok=True)
    password = secrets.token_hex(12)
    account = f"{LOGIN}:{password}\n"
    cases = []
    with tempfile.TemporaryDirectory(prefix="vclient-acceptance-") as directory:
        work = Path(directory)
        home = work / "home"
        (home / ".config").mkdir(parents=True)
        official_account = args.official_credentials.read_text(encoding="utf-8").strip() + "\n" if (
            args.official_credentials) else account
        official_login, separator, official_password = official_account.strip().partition(":")
        if not separator or not official_login or not official_password:
            raise ValueError("Учебные данные должны иметь вид LOGIN:PASSWORD")
        for path, content in (
            (home / ".config/vclient.conf", official_account),
            (work / "account.conf", account),
            (work / "official-account.conf", official_account),
            (work / "wrong.conf", f"{official_login}:{secrets.token_hex(12)}\n"),
            (work / "unknown.conf", f"other_academic:{official_password}\n"),
            (work / "bad.conf", f"{LOGIN}\n"),
        ):
            path.write_text(content, encoding="utf-8")
        (work / "directory").mkdir()
        env = {**os.environ, "HOME": str(home), "LC_ALL": "C"}

        def fixture(name, data):
            (work / name).write_bytes(data)
            (fixture_dir / name).write_bytes(data)

        def command(input_name="single.bin", credentials="account.conf", output="result.txt", **options):
            return ["-a", options.get("host", HOST), "-p", str(options.get("port", PORT)),
                    "-i", input_name, "-o", output, "-c", credentials]

        def error(command_args, *needles):
            return command_args, 1, None, needles

        def result(command_args, expected):
            return command_args, 0, expected, ()

        def case(cid, title, kind, requirement, precondition, input_description, expected,
                 runs, provider="Без сервера", events=None):
            record = {"id": cid, "title": title, "kind": kind, "requirement": requirement,
                      "precondition": precondition, "input": input_description, "expected": expected,
                      "provider": provider, "commands": [], "status": "PASS" if runs else "SKIP"}
            cases.append(record)
            if runs is None:
                record["result"] = "Официальный сервер не задан"
                return record
            for arguments, exit_expected, output_expected, needles in runs:
                result_file = work / "result.txt"
                result_file.unlink(missing_ok=True)
                command_line = shlex.join(["vclient", *arguments])
                fact = {"command": command_line}
                record["commands"].append(fact)
                try:
                    proc = subprocess.run([args.client, *arguments], cwd=work, env=env,
                                          capture_output=True, text=True, timeout=7)
                    received = result_file.read_text(encoding="utf-8") if result_file.exists() else None
                    selected_stream = proc.stdout if exit_expected == 0 else proc.stderr
                    valid = (proc.returncode == exit_expected and received == output_expected
                             and all(needle in selected_stream for needle in needles)
                             and (not proc.stderr if exit_expected == 0 else not proc.stdout))
                    fact.update(exit=proc.returncode, stdout=proc.stdout, stderr=proc.stderr,
                                output=received, passed=valid)
                    if received is not None:
                        (fixture_dir / f"{cid}-{len(record['commands'])}-result.txt").write_text(
                            received, encoding="utf-8")
                except subprocess.TimeoutExpired:
                    fact.update(exit=None, stdout="", stderr="Тайм-аут клиента (7 с)",
                                output=None, passed=False)
                if not fact["passed"]:
                    record["status"] = "FAIL"
            if events is not None:
                record["events"] = events
            statuses = sorted({str(item["exit"]) for item in record["commands"]})
            record["result"] = f"Выполнено запусков: {len(runs)}. Коды завершения: {', '.join(statuses)}."
            return record

        single = [[42]]
        mixed = [[4, -3, 8], [-5], [7, -7]]
        bounds = [[MAX32], [MIN32], [MAX32, -MAX32], [0]]
        fixture("single.bin", vectors_to_bytes(single))
        fixture("bounds.bin", vectors_to_bytes(bounds))
        mixed_text = "3\n3 4 -3 8\n1 -5\n2 7 -7\n"
        fixture("mixed.txt", mixed_text.encode())
        filer_log = None
        if args.filer:
            with zipfile.ZipFile(args.filer) as archive:
                tools = [n for n in archive.namelist() if Path(n).name == "filer_int32_t"]
                if len(tools) != 1:
                    raise RuntimeError("В архиве должен быть ровно один filer_int32_t")
                filer = work / "filer_int32_t"
                filer.write_bytes(archive.read(tools[0]))
                filer.chmod(0o700)
            proc = subprocess.run(["./filer_int32_t", "mixed.txt", "mixed.bin"], cwd=work,
                                  check=True, capture_output=True, timeout=7)
            mixed_bytes = (work / "mixed.bin").read_bytes()
            if mixed_bytes != vectors_to_bytes(mixed):
                raise RuntimeError("Данные filer_int32_t не совпали с независимой упаковкой")
            filer_log = "$ ./filer_int32_t mixed.txt mixed.bin\n" + (
                proc.stdout + proc.stderr).decode("utf-8", errors="replace")
        else:
            mixed_bytes = vectors_to_bytes(mixed)
        fixture("mixed.bin", mixed_bytes)
        for name, contents in (
            ("empty.bin", b""), ("short-header.bin", b"\x01\x00\x00"),
            ("short-vector.bin", binary(1, 2, 42) + b"\x01"),
            ("zero-count.bin", binary(0)), ("negative-count.bin", binary(-1)),
            ("large-count.bin", binary(MAX32, 1, 17)), ("zero-size.bin", binary(1, 0, 17)),
            ("negative-size.bin", binary(1, -1, 17)), ("large-size.bin", binary(1, MAX32, 17)),
            ("trailing.bin", binary(1, 1, 42) + b"\x01"),
        ):
            fixture(name, contents)
        if filer_log:
            (artifacts / "filer_int32_t.log").write_text(filer_log, encoding="utf-8")
        for name, matrix in (("single", single), ("mixed", mixed), ("bounds", bounds)):
            fixture(f"{name}-expected.txt", sum_reference(matrix).encode())

        case("A01", "Справка", "Позитивный", "4.2.6",
             "Собрать vclient; сервер не требуется.", "Без параметров и -h.",
             "Код 0, описание ключей и значений по умолчанию, stderr пуст.",
             [(a, 0, None, ("Usage:", "-a ADDRESS", "-i INPUT", "-o OUTPUT",
                            "33333", "~/.config/vclient.conf")) for a in ([], ["-h"])])
        case("A02", "Ошибки командной строки", "Негативный", "4.2.6",
             "Собрать vclient.", "Пропуск обязательных полей, неизвестный ключ, длинный --help, "
             "ключ без значения, дубликат, порты 0, -1, 65536 и 80x.",
             "Код 1 и диагностика командной строки. Проект интерфейса предусматривает короткие ключи.",
             [error(["-a", HOST], "UserInterface::validate", "-i", "-o"),
              error(["-z"], "unknown option"), error(["--help"], "unknown option"),
              error(["-a"], "missing value"), error(["-a", HOST, "-a", HOST], "duplicate option"),
              *[error(["-p", port], "invalid -p value") for port in ("0", "-1", "65536", "80x")]])
        case("A03", "Чтение учётных данных", "Негативный", "4.2.6",
             "Подготовить временный каталог и одно корректное двоичное задание.",
             "Не существующий файл учётных данных и файл без разделителя LOGIN:PASSWORD.",
             "Код 1, диагностика чтения учётных данных; пароль отсутствует в выводе.",
             [error(command(credentials=name), "Authenticator::readCredentials")
              for name in ("missing.conf", "bad.conf")])
        case("A04", "Неполный двоичный файл", "Негативный", "4.2.1, 4.2.2, 4.2.6",
             "Создать пустой файл, заголовок из трёх байт и неполный вектор.",
             "missing.bin, empty.bin, short-header.bin, short-vector.bin.",
             "Код 1, диагностика DataReader; выходной файл отсутствует.",
             [error(command(input_name=name), "DataReader::readVectors")
              for name in ("missing.bin", "empty.bin", "short-header.bin", "short-vector.bin")])
        case("A05", "Недопустимые размеры и лишние байты", "Негативный",
             "4.2.1, 4.2.2, 4.2.6",
             "Подготовить фикстуры с нулевым, отрицательным и чрезмерным N либо S.",
             "zero-count.bin, negative-count.bin, large-count.bin, zero-size.bin, "
             "negative-size.bin, large-size.bin, trailing.bin.",
             "Код 1 и диагностика DataReader без длительного выделения памяти.",
             [error(command(input_name=name), "DataReader::readVectors") for name in (
                 "zero-count.bin", "negative-count.bin", "large-count.bin", "zero-size.bin",
                 "negative-size.bin", "large-size.bin", "trailing.bin")])

        official_error = None
        with ExitStack() as stack:
            try:
                official = stack.enter_context(official_server(args.server, work, artifacts))
            except (OSError, RuntimeError) as error_detail:
                official_error = str(error_detail)
                official = None

            def official_case(*fields, runs):
                return case(*fields, runs if official else None, "Официальный server_static")

            official_case("A06", "Один вектор и значения по умолчанию", "Позитивный",
                          "4.2.1–4.2.6", "Запустить официальный сервер на 33333, подготовить временный HOME.",
                          "single.bin содержит [42]; ключи -p и -c не заданы.",
                          "Аутентификация успешна. Код 0 и файл «1 42» с переводом строки.",
                          runs=[result(["-a", HOST, "-i", "single.bin", "-o", "result.txt"],
                                       sum_reference(single))])
            official_case("A07", "Разная длина и порядок параметров", "Позитивный",
                          "4.2.1–4.2.6", "Запустить официальный сервер, подготовить mixed.bin.",
                          "Три вектора [4, -3, 8], [-5], [7, -7]; адрес localhost и изменённый порядок ключей.",
                          "Код 0, точный файл «3 9 -5 0» с переводом строки.",
                          runs=[result(["-o", "result.txt", "-i", "mixed.bin", "-c", "official-account.conf",
                                        "-p", str(PORT), "-a", "localhost"], sum_reference(mixed))])
            official_case("A08", "Граничные int32_t", "Позитивный", "4.2.1–4.2.6",
                          "Запустить официальный сервер. Суммы в каждом векторе лежат в int32_t.",
                          "bounds.bin с INT32_MAX, INT32_MIN и двумя нулевыми результатами.",
                          "Код 0, «4 2147483647 -2147483648 0 0» и перевод строки.",
                          runs=[result(command("bounds.bin", credentials="official-account.conf"), sum_reference(bounds))])
            official_case("A09", "Отказ в аутентификации", "Негативный", "4.2.3, 4.2.4, 4.2.6",
                          "Запустить официальный сервер с временной учебной записью.",
                          "Неверный пароль существующего пользователя и неизвестный пользователь.",
                          "Код 1, сервер отвечает ERR, файл результатов отсутствует.",
                          runs=[error(command(credentials=name), "server reply ERR")
                                for name in ("wrong.conf", "unknown.conf")])
            official_case("A10", "Ошибка открытия выходного файла", "Негативный",
                          "4.2.1, 4.2.5, 4.2.6",
                          "Запустить официальный сервер; подготовить каталог directory.",
                          "В ключе -o используется уже существующий каталог.",
                          "После обмена код 1 и диагностика DataWriter.",
                          runs=[error(command(credentials="official-account.conf", output="directory"),
                                      "DataWriter::write", "directory")])
            official_case("A11", "Ошибка записи выходного файла", "Негативный",
                          "4.2.1, 4.2.5, 4.2.6", "Запустить официальный сервер; Linux предоставляет /dev/full.",
                          "Ключ -o указывает /dev/full.",
                          "После обмена код 1, диагностика ошибки записи.",
                          runs=[error(command(credentials="official-account.conf", output="/dev/full"),
                                      "DataWriter::write", "/dev/full")])

        with socket.socket() as closed:
            closed.bind((HOST, 0))
            closed_port = closed.getsockname()[1]
            case("A12", "Ошибки установления соединения", "Негативный", "4.2.3, 4.2.6",
                 "Подготовить корректный вход и освободить серверный TCP-порт.",
                 "Локальный порт без слушателя и недопустимый адрес «host name».",
                 "Код 1, диагностирован адрес или отказ в соединении.",
                 [error(command(port=closed_port), "Communicator::connect", "Connection refused"),
                  error(command(host="host name", port=closed_port), "Communicator::connect", "host name")])

        def local_case(cid, title, kind, mode, description, expected, needles=(), matrix=mixed):
            record = None
            try:
                with protocol_server(password, matrix, mode) as (port, events):
                    output_case = result(command("mixed.bin", port=port), sum_reference(matrix)) if not needles else (
                        error(command("mixed.bin", port=port), *needles))
                    record = case(cid, title, kind, "4.2.3–4.2.6",
                                  "Локальный контрольный сервер на loopback; вход mixed.bin.",
                                  description, expected, [output_case], "Контрольный сервер", events)
            except RuntimeError as err:
                if record is None:
                    raise
                record["status"] = "FAIL"
                record["result"] += " " + str(err)
            return record

        first = local_case("A13", "Протокол и дробление ответа", "Позитивный", "fragmented",
                           "Соль и SHA-1 проверяются независимо; сервер дробит OK и результаты.",
                           "Сверены байты векторов; код 0 и точный результат.")
        second = local_case("A14", "Повторный независимый запуск", "Позитивный", "fragmented",
                            "Повтор входа A13 с новой TCP-сессией.",
                            "Получена другая соль, результаты равны эталону и результату A13.")
        if not first.get("events") or not second.get("events") or first["events"][0] == second["events"][0]:
            second["status"] = "FAIL"
            second["result"] += " Независимость соли не подтверждена."
        local_case("A15", "Разрыв до ответа", "Негативный", "early-eof",
                   "Сервер принимает AUTH и закрывает соединение.",
                   "Код 1, диагностика EOF при получении 0 из 2 байт.",
                   ("Communicator::receiveExact", "0/2 bytes received", "unexpected EOF"))
        local_case("A16", "Неполный ответ аутентификации", "Негативный", "short-auth",
                   "После AUTH сервер отправляет один байт O и закрывается.",
                   "Код 1, диагностика EOF при получении 1 из 2 байт.",
                   ("Communicator::receiveExact", "1/2 bytes received", "unexpected EOF"))
        local_case("A17", "Некорректный ответ аутентификации", "Негативный", "invalid-auth",
                   "После AUTH сервер отвечает NO.",
                   "Код 1 с диагностикой о допустимых ответах OK и ERR.",
                   ("Communicator::readAuthReply", "expected OK or ERR"))
        local_case("A18", "Неполный результат вектора", "Негативный", "short-result",
                   "Аутентификация успешна; сервер возвращает только 2 байта результата.",
                   "Код 1, диагностика EOF, файл результата отсутствует.",
                   ("Communicator::receiveExact", "2/4 bytes received", "unexpected EOF"))

    totals = {"passed": sum(c["status"] == "PASS" for c in cases),
              "failed": sum(c["status"] == "FAIL" for c in cases),
              "blocked": sum(c["status"] == "SKIP" for c in cases)}
    info = {"platform": platform.platform(), "os": platform.freedesktop_os_release()["PRETTY_NAME"],
            "official_tool": official, "official_error": official_error,
            "filer": bool(filer_log), "cases": cases, "totals": totals}
    (artifacts / "Приемочное.json").write_text(json.dumps(info, ensure_ascii=False, indent=2) + "\n",
                                              encoding="utf-8")
    with (artifacts / "Приемочное.txt").open("w", encoding="utf-8") as log:
        print(info["os"], info["platform"], file=log)
        for record in cases:
            print(f"\n{record['id']}  {record['status']}  {record['title']}  ({record['provider']})",
                  file=log)
            print(record["expected"], file=log)
            for run in record["commands"]:
                print("$", run["command"], file=log)
                print("Exit:", run["exit"], "stdout:", repr(run["stdout"]),
                      "stderr:", repr(run["stderr"]), "result.txt:", repr(run["output"]), file=log)
            for event in record.get("events", []):
                print(event, file=log)
            print(record["result"], file=log)
        print(totals, file=log)
    print(totals)
    for record in cases:
        print(record["id"], record["status"], record["title"])
    if official_error:
        print("Официальный сервер:", official_error)
    return int(bool(totals["failed"] or totals["blocked"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=lambda p: str(Path(p).resolve()), default="./vclient")
    parser.add_argument("--server", type=Path, help="Локальный файл server_static")
    parser.add_argument("--official-credentials", type=Path,
                        help="Отдельный файл LOGIN:PASSWORD для предоставленного учебного сервера")
    parser.add_argument("--filer", type=Path, help="Локальный учебный архив filer.zip")
    parser.add_argument("--artifacts", type=Path, required=True, help="Отдельный каталог для результатов")
    options = parser.parse_args()
    if options.server and not options.official_credentials:
        parser.error("--server требует --official-credentials с предоставленной учебной записью")
    raise SystemExit(main(options))
