#!/bin/sh
# Writes a .env for a throw-away run (CI, a quick local try): .env.example without the development overlay, with
# random passwords and keys, notifications archived but never sent. Refuses to overwrite an existing .env.
exec "$(dirname "$0")/../deploy/write-env.sh" --trial
