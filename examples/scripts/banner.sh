#!/usr/bin/env bash
#tags = ["banner", "example"]
#services = ["ftp", "smtp", "ssh"]
#call_format = "bash {{script}} {{ip}} {{each_port}}"
#timeout = 5

# Prints the first line a server sends. If it sends nothing, the timeout above
# stops the script. /dev/tcp is a feature of bash, sh does not have it.
exec 3<>"/dev/tcp/$1/$2" || exit 1
IFS= read -r line <&3
echo "$1 port $2: ${line%$'\r'}"
