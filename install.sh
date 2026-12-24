#!/usr/bin/env bash
set -e
echo -e "\033[31m\033[1m======================================\033[0m"
echo -e "\033[36m\033[1m        B0LA-HUNT3R\033[0m"
echo -e "\033[32m\033[1m  Verification-first BOLA agent\033[0m"
echo -e "\033[31m\033[1m======================================\033[0m"
echo -e "\033[33m\033[1mSelect an option:\033[0m"
echo -e "\033[36m\033[1m  1) Install B0LA-HUNT3R\033[0m"
echo -e "\033[31m\033[1m  2) Exit\033[0m"
read -rp "Enter choice [1-2]: " choice
case "$choice" in
  1)
    if ! command -v go >/dev/null; then sudo apt update && sudo apt install -y golang-go; fi
    (cd go && go build -o /tmp/b0la-hunt3r ./cmd/b0la-hunt3r)
    sudo install -m 0755 /tmp/b0la-hunt3r /usr/local/bin/b0la-hunt3r
    echo -e "\033[32m\033[1m[+] Installed. Run: b0la-hunt3r menu\033[0m"
    ;;
  2) echo "Bye." ;;
  *) echo "Invalid choice."; exit 1 ;;
esac
