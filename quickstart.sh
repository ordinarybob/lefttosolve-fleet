#!/usr/bin/env bash
set -euo pipefail

INSTALL_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --install-only)
      INSTALL_ONLY=1
      ;;
    -h|--help)
      cat <<'EOF'
LeftToSolve Fleet Quickstart (macOS / Linux / WSL2)

Usage:
  ./quickstart.sh                Install locally, run guided setup, and check health
  ./quickstart.sh --install-only Only set up .venv and the local ./lts-fleet launcher
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --help for usage)" >&2
      exit 2
      ;;
  esac
done

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
VENV_DIR="$ROOT/.venv"
VENV_PY="$VENV_DIR/bin/python"
VENV_CLI="$VENV_DIR/bin/lts-fleet"
WRAPPER="$ROOT/lts-fleet"

echo "=== LeftToSolve Fleet Quickstart ==="
echo "Folder: $ROOT"
echo ""

find_python310() {
  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
        command -v "$cand"
        return 0
      fi
    fi
  done
  return 1
}

UV_BIN=""
if command -v uv >/dev/null 2>&1; then
  UV_BIN="$(command -v uv)"
fi
PY_BIN="$(find_python310 || true)"

if [ -z "$UV_BIN" ] && [ -z "$PY_BIN" ]; then
  echo "[ERROR] Python 3.10 or newer was not found." >&2
  echo "Install Python 3.10+ first:" >&2
  echo "  macOS:         brew install python@3.12" >&2
  echo "  Ubuntu / WSL2: sudo apt update && sudo apt install -y python3 python3-venv" >&2
  exit 1
fi

# 1. Create local virtual environment (.venv)
if [ ! -x "$VENV_PY" ]; then
  echo "[1/3] Creating local Python environment (.venv)..."
  if [ -n "$UV_BIN" ]; then
    "$UV_BIN" venv "$VENV_DIR"
  else
    "$PY_BIN" -m venv "$VENV_DIR"
  fi
else
  echo "[1/3] Local environment (.venv) already exists."
fi

# 2. Install lefttosolve-fleet (offline from bundled wheel when available)
WHEEL_FILE=""
if [ -d "$ROOT/wheels" ]; then
  for wf in "$ROOT"/wheels/lefttosolve_fleet-*.whl; do
    if [ -f "$wf" ]; then
      WHEEL_FILE="$wf"
    fi
  done
fi

echo "[2/3] Installing lefttosolve-fleet into .venv..."
if [ -n "$WHEEL_FILE" ]; then
  INSTALL_TARGET="$WHEEL_FILE"
  echo "      Using bundled package: $(basename "$WHEEL_FILE") (zero extra dependencies)"
else
  INSTALL_TARGET="$ROOT"
  echo "      Installing from local source folder"
fi

INSTALLED=0
if [ -n "$UV_BIN" ]; then
  if "$UV_BIN" pip install --python "$VENV_PY" --no-deps --reinstall "$INSTALL_TARGET"; then
    INSTALLED=1
  fi
fi
if [ "$INSTALLED" -eq 0 ]; then
  "$VENV_PY" -m pip install --no-deps --force-reinstall --quiet "$INSTALL_TARGET"
fi

# 3. Create local launcher so you never need to activate .venv manually
echo "[3/3] Creating local ./lts-fleet launcher..."
cat > "$WRAPPER" <<'EOF'
#!/usr/bin/env sh
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec "$ROOT/.venv/bin/lts-fleet" "$@"
EOF
chmod +x "$WRAPPER"

echo "[OK]  Installed: $("$VENV_CLI" --version)"

if [ "$INSTALL_ONLY" -eq 1 ]; then
  echo ""
  echo "Install complete. Run ./lts-fleet init whenever you are ready to set up your workspace."
  exit 0
fi

echo ""
echo "Checking tools needed to run a fleet:"
MISSING=0
if command -v git >/dev/null 2>&1; then
  echo "  [OK]   Git"
else
  echo "  [MISS] Git         -> install git first (see docs/GETTING_STARTED.md)"
  MISSING=1
fi
if command -v gh >/dev/null 2>&1; then
  echo "  [OK]   GitHub CLI (gh)"
else
  echo "  [MISS] GitHub CLI  -> install gh and run: gh auth login (see docs/GETTING_STARTED.md)"
  MISSING=1
fi
if command -v lake >/dev/null 2>&1 || [ -x "$HOME/.elan/bin/lake" ]; then
  echo "  [OK]   Lean 4 (elan / lake)"
else
  echo "  [MISS] Lean 4      -> https://elan.lean-lang.org (needed to verify proofs locally)"
  MISSING=1
fi

if [ "$MISSING" -ne 0 ]; then
  echo ""
  echo "Install the missing tools above (see docs/GETTING_STARTED.md), then re-run ./quickstart.sh."
  exit 0
fi

if [ ! -f "$ROOT/fleet.config.json" ]; then
  echo ""
  echo "Launching guided setup (./lts-fleet init)..."
  "$VENV_CLI" init
fi

echo ""
echo "Running health check (./lts-fleet doctor)..."
set +e
"$VENV_CLI" doctor
DOC_RC=$?
set -e

echo ""
echo "=== Ready to Go ==="
echo "  Start background helpers:  ./lts-fleet up --detach"
echo "  Check fleet status:        ./lts-fleet status"
echo "  Ready-to-paste prompts:    prompts/ready/solver-a.md, solver-b.md, ..."
echo "  Stop background helpers:   ./lts-fleet down"
exit "$DOC_RC"
