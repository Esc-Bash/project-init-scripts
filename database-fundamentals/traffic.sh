#!/usr/bin/env bash
# traffic.sh: give the VM's nginx a small "shop" site and send it realistic traffic.
#
# Runs on: the learner's linux-devops-basic VM, as root (nginx is preinstalled
# and running there).
# Touches: writes /etc/nginx/conf.d/escbash-shop.conf (a server on port 8080),
#          reloads nginx, empties and refills /var/log/nginx/shop-access.log.
# Safe to run again: each run starts the log from empty.
#
# The log tells a story for the learner to uncover with SQL. Client IPs come
# from the documentation ranges (RFC 5737), so none of them is a real address.
set -euo pipefail

LOG=/var/log/nginx/shop-access.log
CONF=/etc/nginx/conf.d/escbash-shop.conf
SITE=http://127.0.0.1:8080

cat > "$CONF" <<'NGINX'
# escbash Database Fundamentals lab: a pretend shop behind a load balancer.
# The first field of each log line is the client IP the load balancer saw
# (X-Forwarded-For); the rest is nginx's standard "combined" format.
log_format escbash_shop '$http_x_forwarded_for - $remote_user [$time_local] '
                        '"$request" $status $body_bytes_sent '
                        '"$http_referer" "$http_user_agent"';

server {
    listen 8080;
    server_name shop.local;
    access_log /var/log/nginx/shop-access.log escbash_shop;
    default_type application/json;

    location = / {
        default_type text/html;
        return 200 "<html><body><h1>escbash shop</h1></body></html>\n";
    }
    location = /health {
        default_type text/plain;
        return 200 "ok\n";
    }
    location = /api/products {
        return 200 '[{"id":1,"name":"t-shirt","price":19},{"id":2,"name":"mug","price":9},{"id":3,"name":"sticker pack","price":4},{"id":4,"name":"hoodie","price":45}]\n';
    }
    location = /api/orders {
        return 200 '{"order_id":"ok","status":"created"}\n';
    }
    location = /api/pay {
        if ($http_x_lab_fault) {
            return 502 '{"error":"payment provider timeout"}\n';
        }
        return 200 '{"paid":true}\n';
    }
    location / {
        return 404 '{"error":"not found"}\n';
    }
}
NGINX

nginx -t -q
systemctl reload nginx
for _ in 1 2 3 4 5; do curl -fsS -o /dev/null "$SITE/health" && break; sleep 1; done
: > "$LOG"

RANDOM=42   # same request mix on every run
CUSTOMERS=(203.0.113.10 203.0.113.11 203.0.113.12 203.0.113.25 203.0.113.37
           203.0.113.41 203.0.113.58 203.0.113.64 203.0.113.77 203.0.113.82
           203.0.113.90 203.0.113.101)
BROWSERS=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1.15"
          "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Mobile/15E148"
          "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0")
SCANNER=198.51.100.23
PROBE=192.0.2.5

# One visit: a customer browses, orders and pays. With fault=1 the payment
# provider is down and every payment gets a 502.
visit() {
  local fault=$1 ip=${CUSTOMERS[RANDOM % ${#CUSTOMERS[@]}]}
  local ua=${BROWSERS[RANDOM % ${#BROWSERS[@]}]}
  curl -s -H "X-Forwarded-For: $ip" -A "$ua" "$SITE/" "$SITE/api/products" >/dev/null
  if (( RANDOM % 3 )); then   # two visits in three go on to buy
    curl -s -o /dev/null -X POST -H "X-Forwarded-For: $ip" -A "$ua" "$SITE/api/orders"
    local extra=()
    [ "$fault" = 1 ] && extra=(-H "X-Lab-Fault: 1")
    curl -s -o /dev/null -X POST -H "X-Forwarded-For: $ip" -A "$ua" "${extra[@]}" "$SITE/api/pay"
  fi
}

probe() {
  curl -s -o /dev/null -H "X-Forwarded-For: $PROBE" -A "kube-probe/1.31" "$SITE/health"
}

scan() {
  local paths=(/wp-login.php /.env /admin /phpmyadmin/ /.git/config /backup.zip /api/v1/debug /server-status)
  curl -s -H "X-Forwarded-For: $SCANNER" -A "zgrab/0.x" "${paths[@]/#/$SITE}" >/dev/null
}

phase() {   # phase <seconds> <fault 0|1> <visits per second>
  local seconds=$1 fault=$2 rate=$3 s i
  for ((s = 0; s < seconds; s++)); do
    for ((i = 0; i < rate; i++)); do visit "$fault"; done
    probe
    (( RANDOM % 4 == 0 )) && scan
    sleep 0.4
  done
}

echo "==> Sending traffic to the shop on port 8080 (about 15 seconds)"
phase 8 0 7      # a normal morning
phase 5 1 11     # payment provider outage, and customers retry
phase 6 0 7      # provider recovers

echo "==> Done: $(wc -l < "$LOG") requests written to $LOG"
