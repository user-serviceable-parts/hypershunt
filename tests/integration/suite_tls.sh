#!/bin/bash
# Suite: TLS with a self-signed certificate.

suite_tls() {
    echo "=== TLS (self-signed) ==="
    cat >"$TMPDIR/tls.kdl" <<'EOF'
listener "tcp://127.0.0.1:8443" {
    tls "self-signed"
}
vhost localhost {
    location "/" {
        static root="/tmp/www" {
index-file index.html;
}
    }
}
EOF
    start_server "$TMPDIR/tls.kdl" 8443 "https" \
        || { fail "tls/server_start" "hypershunt failed"; return; }

    assert_status "tls/200"  200 "https://127.0.0.1:8443/" -k
    assert_body   "tls/body" "Hello hypershunt" "https://127.0.0.1:8443/" -k

    stop_server

    suite_tls_acme_startup
}

# An HTTP-01 validation arrives on hypershunt's own plain listener, so
# startup must not wait for the CA.  The CA here accepts connections
# and never answers: every listener has to serve regardless.
suite_tls_acme_startup() {
    echo "=== TLS (ACME, unresponsive CA) ==="
    python3 -c '
import socket
s = socket.create_server(("127.0.0.1", 8449))
held = []
while True:
    held.append(s.accept())
' &
    local ca_pid=$!
    BACKEND_PIDS+=("$ca_pid")
    local state="$TMPDIR/acme_state"
    mkdir -p "$state/certs/localhost"

    cat >"$TMPDIR/acme.kdl" <<EOF
server state-dir="$state"
certificate "c" {
    tls "acme" server="https://127.0.0.1:8449/directory" {
        domain "localhost"
    }
}
listener "tcp://127.0.0.1:8448"
listener "tcp://127.0.0.1:8443" { tls "ref" name="c"; }
vhost localhost {
    location "/" {
        static root="/tmp/www" {
            index-file index.html
        }
    }
}
EOF
    # Nothing stored: a self-signed stand-in.
    if start_server "$TMPDIR/acme.kdl" 8448; then
        assert_status "tls/acme_hung/http"  200 "http://127.0.0.1:8448/"
        assert_status "tls/acme_hung/https" 200 \
            "https://127.0.0.1:8443/" -k
        stop_server
    else
        fail "tls/acme_hung/start" "startup waited for the CA"
    fi

    # A stored P-256 certificate, due for reissue: it keeps serving.
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -subj /CN=stored-p256 -days 80 \
        -addext "subjectAltName=DNS:localhost" \
        -keyout "$state/certs/localhost/key.pem" \
        -out "$state/certs/localhost/cert.pem" 2>/dev/null
    if start_server "$TMPDIR/acme.kdl" 8448; then
        assert_status "tls/acme_p256/http" 200 "http://127.0.0.1:8448/"
        local subject
        subject=$(openssl s_client -connect 127.0.0.1:8443 \
            -servername localhost </dev/null 2>/dev/null \
            | openssl x509 -noout -subject 2>/dev/null) || subject=""
        if [[ "$subject" == *stored-p256* ]]; then
            pass "tls/acme_p256/serves_stored_cert"
        else
            fail "tls/acme_p256/serves_stored_cert" "got: $subject"
        fi
        assert_log "tls/acme_p256/reissue_attempted" \
            "reissuing ACME certificate"
        stop_server
    else
        fail "tls/acme_p256/start" "startup waited for the CA"
    fi
    kill "$ca_pid" 2>/dev/null || true
}
