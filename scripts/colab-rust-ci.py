#!/usr/bin/env python3
"""Roda a CI do atrium-rust dentro de uma VM do Colab.

Execução típica (a partir do host, com uma sessão Colab já existente):

    colab exec -s <sessao> --file scripts/colab-rust-ci.py

O script:
  1. garante rustup (perfil minimal) com rustfmt, clippy e alvo
     wasm32-unknown-unknown em ~/.cargo; se o rustup já existir, não reinstala;
  2. localiza /tmp/atrium-rust; se houver /tmp/atrium-rust.bundle, extrai com
     git clone em diretório temporário privado (substituindo apenas um clone
     anterior limpo) e, se ATRIUM_CI_EXPECTED_REF estiver definido, aplica e
     valida a branch/tag/commit esperado;
  3. roda `bash scripts/ci.sh` capturando cada etapa (higiene, fmt, clippy,
     test, wasm), com log completo em /tmp/atrium-rust-ci.log;
  4. exige que todas as etapas obrigatórias tenham sido observadas e passado
     (com exceções explícitas de --no-hygiene e --fast/--no-wasm) antes de
     declarar sucesso;
  5. grava /tmp/atrium-rust-ci-result.json com pass/fail, duração e tails de
     log limitados, e imprime um resumo em pt-BR.

Não usa segredos e não acessa rede além do rustup e do registro de crates.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

TMP_ROOT = Path(os.environ.get("ATRIUM_CI_TMP_ROOT", "/tmp"))
REPO_DIR = TMP_ROOT / "atrium-rust"
BUNDLE_PATH = TMP_ROOT / "atrium-rust.bundle"
RESULT_PATH = TMP_ROOT / "atrium-rust-ci-result.json"
FULL_LOG_PATH = TMP_ROOT / "atrium-rust-ci.log"
DEFAULT_TARGET_DIR = str(TMP_ROOT / "atrium-rust-target")

MAX_TAIL_CHARS = 4000
MAX_OVERALL_TAIL_CHARS = 8000

STAGE_ORDER = ["higiene", "fmt", "clippy", "test", "wasm"]
DEFAULT_STAGE_LABELS = {
    "higiene": "scripts/check-hygiene.sh",
    "fmt": "cargo fmt --all -- --check",
    "clippy": "cargo clippy --workspace --all-targets -- -D warnings",
    "test": "cargo test --workspace",
    "wasm": "cargo check -p atrium-ui --target wasm32-unknown-unknown",
}
STAGE_MARKER_RE = re.compile(r"^== \[etapa:([a-z0-9_-]+)\] (.*) ==$")


class TailBuffer:
    """Guarda apenas os últimos `max_chars` caracteres de um fluxo de log."""

    def __init__(self, max_chars: int) -> None:
        self.max_chars = max_chars
        self._chunks: deque[str] = deque()
        self._size = 0

    def add(self, chunk: str) -> None:
        if not chunk:
            return
        self._chunks.append(chunk)
        self._size += len(chunk)
        while self._size > self.max_chars * 2 and self._chunks:
            self._size -= len(self._chunks.popleft())

    def get(self) -> str:
        text = "".join(self._chunks)
        if len(text) > self.max_chars:
            return "…[início truncado]…\n" + text[-self.max_chars :]
        return text


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_env() -> dict[str, str]:
    env = os.environ.copy()
    home = Path.home()
    cargo_bin = str(home / ".cargo" / "bin")
    local_bin = str(home / ".local" / "bin")
    current_path = env.get("PATH", "")
    parts = [cargo_bin, local_bin, current_path]
    env["PATH"] = ":".join(part for part in parts if part)
    env["CARGO_TERM_COLOR"] = "never"
    env["NO_COLOR"] = "1"
    env["RUST_BACKTRACE"] = "1"
    if not env.get("CARGO_TARGET_DIR"):
        env["CARGO_TARGET_DIR"] = DEFAULT_TARGET_DIR
    return env


def open_safe_output(path: Path, *, binary: bool = False):
    """Abre um arquivo para escrita recusando symlinks no caminho final."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise RuntimeError(
            f"não foi possível abrir {path} com segurança: {exc}"
        ) from exc
    if binary:
        return os.fdopen(fd, "wb")
    return os.fdopen(fd, "w", encoding="utf-8", errors="replace")


def write_text_atomic(path: Path, content: str) -> None:
    """Grava texto via arquivo temporário + os.replace (não segue symlink no destino)."""
    fd = -1
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", dir=str(path.parent)
        )
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
    finally:
        if fd != -1:
            os.close(fd)
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def download_file(url: str, destination: Path, timeout: float = 120.0) -> None:
    request = urllib.request.Request(
        url, headers={"User-Agent": "atrium-rust-ci/1.0"}
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with urllib.request.urlopen(request, timeout=timeout) as response:
        fd = os.open(destination, flags, 0o600)
        with os.fdopen(fd, "wb") as handle:
            shutil.copyfileobj(response, handle)


def run_setup(
    command: list[str],
    env: dict[str, str],
    *,
    timeout: float = 1200.0,
    label: str = "",
) -> subprocess.CompletedProcess[str]:
    description = label or " ".join(command)
    print(f"[colab-ci] {description}...", flush=True)
    result = subprocess.run(
        command,
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        tail = (result.stdout + "\n" + result.stderr).strip()[-2500:]
        raise RuntimeError(
            f"comando falhou (código {result.returncode}): {' '.join(command)}\n{tail}"
        )
    return result


def ensure_rust(env: dict[str, str], workdir: Path) -> None:
    home = Path.home()
    cargo_bin_dir = home / ".cargo" / "bin"
    rustup_path = shutil.which("rustup", path=env["PATH"])
    if rustup_path is None and (cargo_bin_dir / "rustup").exists():
        rustup_path = str(cargo_bin_dir / "rustup")
    cargo_path = shutil.which("cargo", path=env["PATH"])
    if cargo_path is None and (cargo_bin_dir / "cargo").exists():
        cargo_path = str(cargo_bin_dir / "cargo")

    if rustup_path is None and cargo_path is None:
        print(
            "[colab-ci] Rust não encontrado em ~/.cargo; instalando rustup "
            "(minimal + rustfmt + clippy + wasm32-unknown-unknown)...",
            flush=True,
        )
        init_script = workdir / "rustup-init.sh"
        download_file("https://sh.rustup.rs", init_script)
        try:
            run_setup(
                [
                    "sh",
                    str(init_script),
                    "-y",
                    "--no-modify-path",
                    "--profile",
                    "minimal",
                    "--default-toolchain",
                    "stable",
                    "--component",
                    "rustfmt",
                    "--component",
                    "clippy",
                    "--target",
                    "wasm32-unknown-unknown",
                ],
                env,
                timeout=1800.0,
                label="instalando rustup/toolchain",
            )
        finally:
            init_script.unlink(missing_ok=True)
        rustup_path = shutil.which("rustup", path=env["PATH"]) or (
            str(cargo_bin_dir / "rustup")
            if (cargo_bin_dir / "rustup").exists()
            else None
        )
        if rustup_path is None:
            raise RuntimeError("rustup não encontrado após a instalação.")
    elif rustup_path is None:
        print(
            f"[colab-ci] cargo já existe em {cargo_path} (sem rustup); "
            "usando a toolchain existente sem reinstalar.",
            flush=True,
        )
        return
    else:
        print(
            f"[colab-ci] rustup já existe em {rustup_path}; não reinstalando.",
            flush=True,
        )

    assert rustup_path is not None
    show = subprocess.run(
        [rustup_path, "show", "active-toolchain"],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if show.returncode != 0 or not show.stdout.strip():
        run_setup(
            [rustup_path, "toolchain", "install", "stable", "--profile", "minimal"],
            env,
            timeout=1800.0,
            label="instalando toolchain stable",
        )
        run_setup(
            [rustup_path, "default", "stable"],
            env,
            timeout=120.0,
            label="definindo toolchain stable como padrão",
        )

    components = subprocess.run(
        [rustup_path, "component", "list", "--installed"],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    installed_components = components.stdout if components.returncode == 0 else ""
    for component in ("rustfmt", "clippy"):
        if not re.search(rf"^{component}(-|\s|$)", installed_components, re.MULTILINE):
            run_setup(
                [rustup_path, "component", "add", component],
                env,
                timeout=600.0,
                label=f"adicionando componente {component}",
            )

    targets = subprocess.run(
        [rustup_path, "target", "list", "--installed"],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    installed_targets = targets.stdout.split() if targets.returncode == 0 else []
    if "wasm32-unknown-unknown" not in installed_targets:
        run_setup(
            [rustup_path, "target", "add", "wasm32-unknown-unknown"],
            env,
            timeout=600.0,
            label="adicionando alvo wasm32-unknown-unknown",
        )


def apply_expected_ref(
    repo: Path,
    expected_ref: str,
    env: dict[str, str],
    *,
    allow_checkout: bool,
) -> None:
    if not expected_ref:
        return
    if any(ch.isspace() for ch in expected_ref) or expected_ref.startswith("-"):
        raise RuntimeError(f"ref esperada inválida: {expected_ref!r}")

    if allow_checkout:
        checkout = subprocess.run(
            ["git", "-C", str(repo), "checkout", "--quiet", expected_ref],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        if checkout.returncode != 0:
            raise RuntimeError(
                f"não foi possível aplicar a ref esperada '{expected_ref}' no clone "
                f"do bundle: {checkout.stderr.strip()}"
            )

    resolved = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "rev-parse",
            "--verify",
            f"{expected_ref}^{{commit}}",
        ],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if resolved.returncode != 0 or head.returncode != 0:
        raise RuntimeError(
            f"não foi possível validar a ref esperada '{expected_ref}' no repositório."
        )
    expected_commit = resolved.stdout.strip()
    actual_commit = head.stdout.strip()
    if expected_commit != actual_commit:
        raise RuntimeError(
            f"HEAD {actual_commit} difere da ref esperada '{expected_ref}' "
            f"({expected_commit})."
        )


def ensure_repo(
    env: dict[str, str],
    workdir: Path,
    expected_ref: str,
) -> Path:
    if shutil.which("git", path=env["PATH"]) is None:
        raise RuntimeError("git não encontrado na VM do Colab.")

    repo = REPO_DIR
    if BUNDLE_PATH.is_symlink():
        raise RuntimeError(
            f"o bundle em {BUNDLE_PATH} é um symlink; recusei usá-lo por segurança."
        )
    if repo.is_symlink():
        raise RuntimeError(
            f"{repo} é um symlink; recusei usar ou remover esse caminho."
        )

    if BUNDLE_PATH.is_file():
        if repo.exists():
            if not repo.is_dir():
                raise RuntimeError(f"{repo} existe e não é um diretório.")
            if (repo / ".git").exists():
                status = subprocess.run(
                    ["git", "-C", str(repo), "status", "--porcelain"],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                if status.returncode != 0:
                    raise RuntimeError(
                        f"não foi possível inspecionar {repo}: {status.stderr.strip()}"
                    )
                if status.stdout.strip():
                    raise RuntimeError(
                        f"{repo} tem alterações locais não commitadas; "
                        "recusei sobrescrever o clone existente."
                    )
            elif any(repo.iterdir()):
                raise RuntimeError(
                    f"{repo} existe e não é um repositório git; "
                    "remova-o manualmente para permitir o clone do bundle."
                )

        staging_parent = Path(
            tempfile.mkdtemp(prefix="staged-", dir=str(workdir))
        )
        staged_repo = staging_parent / "repo"
        try:
            print(
                f"[colab-ci] Extraindo {BUNDLE_PATH} com git clone em diretório "
                f"temporário privado...",
                flush=True,
            )
            run_setup(
                ["git", "clone", "--quiet", str(BUNDLE_PATH), str(staged_repo)],
                env,
                timeout=300.0,
                label="git clone do bundle",
            )
            if not (staged_repo / ".git").exists():
                raise RuntimeError("falha ao clonar o bundle em diretório temporário.")

            if expected_ref:
                print(
                    f"[colab-ci] Aplicando ref esperada '{expected_ref}'...",
                    flush=True,
                )
                apply_expected_ref(
                    staged_repo, expected_ref, env, allow_checkout=True
                )

            if repo.exists():
                if (repo / ".git").exists():
                    print(
                        f"[colab-ci] Removendo clone anterior limpo em {repo} para "
                        "instalar o clone atualizado.",
                        flush=True,
                    )
                    shutil.rmtree(repo)
                else:
                    repo.rmdir()
            staged_repo.rename(repo)
        finally:
            shutil.rmtree(staging_parent, ignore_errors=True)

        if not (repo / ".git").exists():
            raise RuntimeError(f"falha ao clonar o bundle em {repo}.")
        return repo

    if (repo / ".git").exists():
        print(
            f"[colab-ci] Usando repositório existente em {repo} "
            "(bundle ausente; sem re-clone).",
            flush=True,
        )
        apply_expected_ref(repo, expected_ref, env, allow_checkout=False)
        return repo

    raise RuntimeError(
        f"Repositório {repo} não encontrado e bundle {BUNDLE_PATH} ausente."
    )


def git_info(repo: Path, env: dict[str, str]) -> tuple[str | None, str | None]:
    commit = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    branch = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--abbrev-ref", "HEAD"],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    commit_value = commit.stdout.strip() if commit.returncode == 0 else None
    branch_value = branch.stdout.strip() if branch.returncode == 0 else None
    return commit_value or None, branch_value or None


def run_ci(
    repo: Path,
    env: dict[str, str],
    result: dict,
    ci_args: list[str],
    log_path: Path,
) -> int:
    command = ["bash", "scripts/ci.sh", *ci_args]
    result["command"] = shlex.join(command)

    stage_state: dict[str, dict] = {}
    stage_order = list(STAGE_ORDER)
    for name in STAGE_ORDER:
        stage_state[name] = {
            "name": name,
            "label": DEFAULT_STAGE_LABELS[name],
            "status": "skipped",
            "exit_code": None,
            "duration_seconds": 0.0,
            "log_tail": "",
            "reason": "não executada",
        }

    stage_buffers: dict[str, TailBuffer] = {}
    stage_starts: dict[str, float] = {}
    overall = TailBuffer(MAX_OVERALL_TAIL_CHARS)
    current_stage: str | None = None
    saw_marker = False
    total_started = time.monotonic()

    def finalize_current(status: str, exit_code: int, end_time: float) -> None:
        nonlocal current_stage
        if current_stage is None:
            return
        entry = stage_state[current_stage]
        entry["status"] = status
        entry["exit_code"] = exit_code
        entry["duration_seconds"] = round(
            max(0.0, end_time - stage_starts[current_stage]), 3
        )
        entry["log_tail"] = stage_buffers[current_stage].get()
        entry.pop("reason", None)
        current_stage = None

    def begin_stage(name: str, label: str, marker_line: str, start_time: float) -> None:
        nonlocal current_stage, saw_marker
        finalize_current("pass", 0, start_time)
        saw_marker = True
        if name not in stage_state:
            stage_state[name] = {
                "name": name,
                "label": label,
                "status": "skipped",
                "exit_code": None,
                "duration_seconds": 0.0,
                "log_tail": "",
                "reason": "não executada",
            }
            stage_order.append(name)
        entry = stage_state[name]
        if label:
            entry["label"] = label
        entry["status"] = "running"
        entry.pop("reason", None)
        buffer = TailBuffer(MAX_TAIL_CHARS)
        buffer.add(marker_line)
        stage_buffers[name] = buffer
        stage_starts[name] = start_time
        current_stage = name

    print(f"[colab-ci] Rodando: {' '.join(command)}", flush=True)

    with open_safe_output(log_path) as full_log:
        process = subprocess.Popen(
            command,
            cwd=repo,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            encoding="utf-8",
            errors="replace",
        )
        assert process.stdout is not None
        for line in process.stdout:
            full_log.write(line)
            overall.add(line)
            print(line, end="", flush=True)
            marker = STAGE_MARKER_RE.match(line.rstrip("\r\n"))
            if marker:
                begin_stage(
                    marker.group(1),
                    marker.group(2),
                    line,
                    time.monotonic(),
                )
            elif current_stage is not None:
                stage_buffers[current_stage].add(line)
        return_code = process.wait()

    end_time = time.monotonic()
    if current_stage is not None:
        finalize_current(
            "pass" if return_code == 0 else "fail",
            0 if return_code == 0 else return_code,
            end_time,
        )
    elif not saw_marker:
        failure_code = return_code if return_code != 0 else 1
        stage_state["ci"] = {
            "name": "ci",
            "label": shlex.join(command),
            "status": "fail",
            "exit_code": failure_code,
            "duration_seconds": round(max(0.0, end_time - total_started), 3),
            "log_tail": overall.get(),
            "reason": "nenhuma etapa com marcador foi observada",
        }
        stage_order.append("ci")

    for name in STAGE_ORDER:
        entry = stage_state[name]
        if entry["status"] == "skipped":
            if name == "higiene" and "--no-hygiene" in ci_args:
                entry["reason"] = "pulada por --no-hygiene"
            elif name == "wasm" and (
                "--fast" in ci_args or "--no-wasm" in ci_args
            ):
                entry["reason"] = "pulada por --fast/--no-wasm"
            elif not saw_marker:
                entry["reason"] = "não executada (marcadores ausentes)"
            elif return_code != 0:
                entry["reason"] = "não alcançada (etapa anterior falhou)"

    result["stages"] = [stage_state[name] for name in stage_order]
    result["log_tail"] = overall.get()

    if not saw_marker:
        failure_code = return_code if return_code != 0 else 1
        result["ok"] = False
        result["exit_code"] = failure_code
        if return_code != 0:
            result["error"] = (
                f"ci.sh terminou com código {return_code} sem imprimir "
                "marcadores de etapa."
            )
        else:
            result["error"] = "nenhuma etapa da CI foi observada (marcadores ausentes)."
        return failure_code

    expected_stages: list[str] = []
    if "--no-hygiene" not in ci_args:
        expected_stages.append("higiene")
    expected_stages.extend(["fmt", "clippy", "test"])
    if "--fast" not in ci_args and "--no-wasm" not in ci_args:
        expected_stages.append("wasm")

    if return_code != 0:
        result["ok"] = False
        result["exit_code"] = return_code
        return return_code

    unknown_stages = [name for name in stage_order if name not in STAGE_ORDER]
    missing_stages = [
        name
        for name in expected_stages
        if stage_state[name]["status"] != "pass"
    ]

    if unknown_stages or missing_stages:
        failure_code = 1
        result["ok"] = False
        result["exit_code"] = failure_code
        parts = []
        if unknown_stages:
            parts.append(
                "marcadores de etapa desconhecidos: " + ", ".join(unknown_stages)
            )
        if missing_stages:
            parts.append(
                "etapas obrigatórias não concluídas: " + ", ".join(missing_stages)
            )
        result["error"] = "; ".join(parts) + "."
        return failure_code

    result["ok"] = True
    result["exit_code"] = 0
    return 0


def write_result(result: dict) -> None:
    try:
        write_text_atomic(
            RESULT_PATH,
            json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        )
    except OSError as exc:
        print(f"[colab-ci] ERRO ao gravar {RESULT_PATH}: {exc}", file=sys.stderr)


def print_summary(result: dict) -> None:
    status_label = "PASSOU" if result.get("ok") else "FALHOU"
    print("")
    print("=== Resumo da CI atrium-rust (Colab) ===")
    print(f"Commit: {result.get('commit') or '?'} (branch {result.get('branch') or '?'})")
    if result.get("expected_ref"):
        print(f"Ref esperada: {result.get('expected_ref')}")
    print(f"Comando: {result.get('command') or '?'}")
    print(f"Resultado geral: {status_label}")
    print(f"Duração total: {float(result.get('duration_seconds') or 0.0):.2f}s")
    if result.get("error"):
        print(f"Erro: {result['error']}")
    for stage in result.get("stages", []):
        status = stage.get("status", "?")
        if status == "pass":
            status_pt = "passou"
        elif status == "fail":
            status_pt = "falhou"
        elif status == "skipped":
            status_pt = "pulada"
        else:
            status_pt = str(status)
        duration = float(stage.get("duration_seconds") or 0.0)
        reason = stage.get("reason")
        suffix = f" — {reason}" if reason else ""
        print(f"  - {stage.get('name')}: {status_pt} ({duration:.2f}s){suffix}")
    print(f"Log completo: {FULL_LOG_PATH}")
    print(f"Resultado JSON: {RESULT_PATH}")


def main() -> int:
    started_monotonic = time.monotonic()
    started_at = now_iso()
    result: dict = {
        "schema": "atrium-rust-ci-result-v1",
        "started_at": started_at,
        "finished_at": None,
        "ok": False,
        "exit_code": None,
        "duration_seconds": 0.0,
        "repo": str(REPO_DIR),
        "commit": None,
        "branch": None,
        "expected_ref": None,
        "ref_validated": False,
        "command": None,
        "workspace_target_dir": None,
        "stages": [
            {
                "name": name,
                "label": DEFAULT_STAGE_LABELS[name],
                "status": "skipped",
                "exit_code": None,
                "duration_seconds": 0.0,
                "log_tail": "",
                "reason": "não executada",
            }
            for name in STAGE_ORDER
        ],
        "log_tail": "",
        "log_path": str(FULL_LOG_PATH),
        "result_path": str(RESULT_PATH),
    }
    exit_code = 1
    passed_ci_args = os.environ.get("ATRIUM_CI_ARGS", "").strip()
    ci_args = shlex.split(passed_ci_args) if passed_ci_args else []
    expected_ref = os.environ.get("ATRIUM_CI_EXPECTED_REF", "").strip()
    result["expected_ref"] = expected_ref or None
    workdir: Path | None = None

    try:
        TMP_ROOT.mkdir(parents=True, exist_ok=True)
        workdir = Path(tempfile.mkdtemp(prefix="atrium-rust-ci-", dir=str(TMP_ROOT)))
        os.chmod(workdir, 0o700)
        env = build_env()
        result["workspace_target_dir"] = env.get("CARGO_TARGET_DIR")
        print(
            f"[colab-ci] Início: {started_at} | destino cargo: "
            f"{env.get('CARGO_TARGET_DIR')} | diretório privado: {workdir}",
            flush=True,
        )
        ensure_rust(env, workdir)
        repo = ensure_repo(env, workdir, expected_ref)
        commit, branch = git_info(repo, env)
        result["commit"] = commit
        result["branch"] = branch
        if expected_ref:
            result["ref_validated"] = True
        print(
            f"[colab-ci] Repositório: {repo} | commit {commit or '?'} "
            f"(branch {branch or '?'})",
            flush=True,
        )
        exit_code = run_ci(repo, env, result, ci_args, workdir / "ci.log")
    except Exception as exc:  # noqa: BLE001 - precisamos registrar qualquer falha no JSON
        exit_code = 1
        result["ok"] = False
        result["exit_code"] = 1
        result["error"] = str(exc)
        for stage in result.get("stages", []):
            if stage.get("status") == "skipped":
                stage["reason"] = "não executada (erro antes da CI)"
        print(f"[colab-ci] ERRO: {exc}", flush=True)
        if workdir is not None:
            try:
                with (workdir / "ci.log").open("a", encoding="utf-8") as handle:
                    handle.write(f"\n[colab-ci] ERRO antes da CI: {exc}\n")
            except OSError:
                pass
    finally:
        if workdir is not None:
            log_file = workdir / "ci.log"
            if log_file.is_file():
                try:
                    os.replace(log_file, FULL_LOG_PATH)
                except OSError as exc:
                    print(
                        f"[colab-ci] ERRO ao publicar log em {FULL_LOG_PATH}: {exc}",
                        file=sys.stderr,
                    )
            shutil.rmtree(workdir, ignore_errors=True)
        result["finished_at"] = now_iso()
        result["duration_seconds"] = round(
            max(0.0, time.monotonic() - started_monotonic), 3
        )
        write_result(result)
        print_summary(result)

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
