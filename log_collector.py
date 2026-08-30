import json
import datetime
import os
import sys


OUTPUT="/var/log/veeam/events.jsonl"


os.makedirs(
    os.path.dirname(OUTPUT),
    exist_ok=True
)


for line in sys.stdin:

    line=line.strip()

    if not line:
        continue


    event={
        "timestamp":
            datetime.datetime.utcnow().isoformat(),

        "source":
            "veeam-decoy",

        "message":
            line
    }


    with open(
        OUTPUT,
        "a"
    ) as f:

        f.write(
            json.dumps(event)
            + "\n"
        )
