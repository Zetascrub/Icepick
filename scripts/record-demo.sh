#!/usr/bin/env bash
# Record the README demo: run IcePick against a lab target, capture the terminal
# session as a GIF, and refresh examples/engagement/ with the run's shareable output.
#
# Uses asciinema (records the session as a replayable .cast) + agg (renders the
# .cast to a GIF). This is cleaner and more headless-friendly than ttygif/ttyrec,
# and the .cast is a small, re-renderable source of truth you can keep in git.
#
# Run this at release time against a KNOWN-VULNERABLE lab you are authorised to
# test (GOAD, Metasploitable 2, Juice Shop). It needs a live target and a TTY, so
# it is operator-run (e.g. inside Exegol), not a CI step.
#
# shortcut: assumes a reachable lab target + installed tools; no CI path (CI has no
# lab). Re-record only when the CLI's on-screen output changes.
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET="${1:-192.168.56.104}"           # default: Metasploitable 2
NAME="${2:-demo}"
CREDS="${3:-}"                            # optional: path to a creds YAML
CAST="assets/demo.cast"
GIF="assets/demo.gif"

for t in asciinema agg icepick; do
  command -v "$t" >/dev/null || { echo "missing: $t"; MISSING=1; }
done
if [ "${MISSING:-0}" = 1 ]; then
  echo "install:  pipx install asciinema ; cargo install --git https://github.com/asciinema/agg ; pipx install icepick-scanner"
  exit 1
fi

CMD="icepick enumerate --target $TARGET --name $NAME"
[ -n "$CREDS" ] && CMD="$CMD --deep --creds-file $CREDS"

echo ">> recording: $CMD"
mkdir -p assets
rm -f "$CAST"
asciinema rec "$CAST" --overwrite --idle-time-limit 2 --command "$CMD"
agg --theme asciinema "$CAST" "$GIF"
echo ">> wrote $GIF"

# Refresh the published example from the run's redacted share/ bundle.
RUNDIR="$(ls -dt runs/*"$NAME"* 2>/dev/null | head -1 || true)"
if [ -n "$RUNDIR" ] && [ -d "$RUNDIR/share" ]; then
  rm -rf examples/engagement
  cp -r "$RUNDIR/share" examples/engagement
  echo ">> refreshed examples/engagement from $RUNDIR/share"
fi
echo ">> done. Review $GIF and examples/engagement/ before committing."
