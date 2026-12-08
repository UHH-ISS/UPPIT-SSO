#!/bin/sh
set -eu

if [ ! -f user_id ] && [ ! -f accounts.json ]; then
    npm run run -- create-identity
fi

username="demo-$(date +%s)"

npm run run -- register "$username"
npm run run -- accounts
npm run run -- login "$username"
