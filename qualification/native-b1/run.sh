#!/bin/sh
# Run one native B1 item as the non-root account with a minimal environment.
cd "$(dirname "$0")" && exec su b1run -s /bin/sh -c "env -i PATH=/usr/bin:/bin HOME=/home/b1run PLAYWRIGHT_BROWSERS_PATH=/opt/nb1/browsers NB1_PHASE=${NB1_PHASE:-none} /opt/nb1/venv/bin/python items.py $1"
