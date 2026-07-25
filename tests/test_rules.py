from logexplain.models import Finding
from logexplain.rules import run_rules
from logexplain.rules.base import (
    rule,
    registered_rules,
    clear_registry,
    run_rules as run_rules_base,
)


# --- Registry mechanics (isolated from the real built-in rules) ---------

def test_rule_decorator_registers_function():
    clear_registry()
    try:
        @rule("dummy")
        def check(entry):
            return None

        names = [name for name, _fn in registered_rules()]
        assert "dummy" in names
    finally:
        # Restore real rules for any tests that run after this one.
        clear_registry()
        import importlib
        import logexplain.rules.ssl as ssl_module
        import logexplain.rules.postgres as postgres_module
        importlib.reload(ssl_module)
        importlib.reload(postgres_module)


def test_first_matching_rule_wins_in_registration_order():
    clear_registry()
    try:
        @rule("first")
        def first_check(entry):
            return Finding(summary="first matched", source="rule:first")

        @rule("second")
        def second_check(entry):
            return Finding(summary="second matched", source="rule:second")

        result = run_rules_base({"lines": ["anything"]})
        assert result.summary == "first matched"
    finally:
        clear_registry()
        import importlib
        import logexplain.rules.ssl as ssl_module
        import logexplain.rules.postgres as postgres_module
        importlib.reload(ssl_module)
        importlib.reload(postgres_module)


def test_rule_that_raises_is_treated_as_no_match_not_a_crash():
    clear_registry()
    try:
        @rule("broken")
        def broken_check(entry):
            raise ValueError("oops")

        @rule("working")
        def working_check(entry):
            return Finding(summary="working matched", source="rule:working")

        result = run_rules_base({"lines": ["anything"]})
        assert result.summary == "working matched"
    finally:
        clear_registry()
        import importlib
        import logexplain.rules.ssl as ssl_module
        import logexplain.rules.postgres as postgres_module
        importlib.reload(ssl_module)
        importlib.reload(postgres_module)


def test_no_matching_rule_returns_none():
    clear_registry()
    try:
        result = run_rules_base({"lines": ["completely unrelated log line"]})
        assert result is None
    finally:
        import importlib
        import logexplain.rules.ssl as ssl_module
        import logexplain.rules.postgres as postgres_module
        importlib.reload(ssl_module)
        importlib.reload(postgres_module)


# --- The real ssl_cert_expired rule, via the public run_rules() ----------
# Entry dicts here match exactly what `logtimeline --format json` emits
# (see logtimeline/render.py: entry_to_dict) - this is the real interface
# contract between the two tools, even though this specific log content
# is synthetic (none of the proliant1 fixtures contain a real cert
# failure - flagged honestly rather than presented as real data).

def _entry(lines, source="swag", timestamp="2026-07-19T00:05:01+00:00"):
    return {
        "timestamp": timestamp,
        "source": source,
        "lines": lines,
        "borrowed": False,
        "untimestamped_source": False,
    }


def test_detects_x509_expired_certificate_error():
    entry = _entry([
        "2026-07-19T00:05:01Z [error] SSL_do_handshake() failed "
        "(SSL: error:x509: certificate has expired or is not yet valid)"
    ])
    finding = run_rules(entry)
    assert finding is not None
    assert "expiry" in finding.summary.lower() or "expired" in finding.summary.lower()
    assert finding.source == "rule:ssl_cert_expired"


def test_detects_expiry_across_continuation_lines():
    # The cert/TLS term and the expiry term can be split across the
    # entry's continuation lines (e.g. a multi-line stack trace) - the
    # rule joins all lines before matching, so this should still fire.
    entry = _entry([
        "2026-07-19T00:05:01Z [error] TLS handshake failed",
        "  reason: NotAfter date in the past",
    ])
    finding = run_rules(entry)
    assert finding is not None
    assert finding.source == "rule:ssl_cert_expired"


def test_does_not_fire_on_certificate_word_alone():
    entry = _entry(["2026-07-19T00:05:01Z certificate loaded from /etc/ssl/certs"])
    assert run_rules(entry) is None


def test_does_not_fire_on_expired_word_alone_without_cert_context():
    entry = _entry(["2026-07-19T00:05:01Z session token expired, please re-authenticate"])
    assert run_rules(entry) is None


def test_does_not_fire_on_unrelated_entry():
    entry = _entry(["2026-07-19T00:05:01Z GET /health 200 OK"])
    assert run_rules(entry) is None


def test_does_not_fire_on_successful_renewal_message():
    entry = _entry([
        "2026-07-19T00:05:01Z certificate successfully renewed, valid until 2027-01-01"
    ])
    assert run_rules(entry) is None


def test_does_not_fire_on_real_swag_health_check_line():
    # Regression test: this exact wording appears in SWAG's real
    # tests/fixtures/sample-docker2.log startup log (via logtimeline) as a
    # routine healthy status line, and an earlier version of this rule
    # matched on it as a false positive - naive "cert" + "expire"
    # co-occurrence without checking for negation.
    entry = _entry([
        "2026-07-12T21:11:15.164416426Z The cert does not expire within "
        "the next day. Let's Encrypt certificate not due for renewal"
    ])
    assert run_rules(entry) is None


# --- The postgres_crash rule --------------------------------------------
# Same honesty flag as ssl.py: positive cases below are synthetic, built
# from genuine, well-known PostgreSQL log wording (not from proliant1,
# since kbdb never actually crashed in the fixtures we have). The negative
# case uses the real fixture line to prove no false positive on normal
# startup output.

def test_detects_panic_level():
    entry = _entry(["2026-07-19T00:05:01.123 UTC [4821] PANIC:  could not write to file \"pg_wal/000000010000000000000012\": No space left on device"])
    finding = run_rules(entry)
    assert finding is not None
    assert finding.source == "rule:postgres_crash"


def test_detects_terminated_by_signal():
    entry = _entry([
        "2026-07-19T00:05:01.123 UTC [4821] LOG:  server process (PID 4901) "
        "was terminated by signal 11: Segmentation fault"
    ])
    finding = run_rules(entry)
    assert finding is not None
    assert finding.source == "rule:postgres_crash"


def test_detects_system_interrupted():
    entry = _entry([
        "2026-07-19T00:05:01.123 UTC [1] LOG:  database system was interrupted; "
        "last known up at 2026-07-19 00:03:12 UTC"
    ])
    finding = run_rules(entry)
    assert finding is not None


def test_detects_connection_refused_with_postgres_context():
    entry = _entry([
        "psql: error: could not connect to server: Connection refused",
        "        Is the server running on host \"kbdb\" (172.18.0.4) and "
        "accepting TCP/IP connections on port 5432?",
    ])
    finding = run_rules(entry)
    assert finding is not None
    assert finding.source == "rule:postgres_crash"


def test_does_not_fire_on_connection_refused_without_postgres_context():
    # Generic connection-refused from an unrelated service should NOT be
    # claimed as a postgres crash just because the phrase matches.
    entry = _entry(["curl: (7) Failed to connect to api.example.com port 443: Connection refused"])
    assert run_rules(entry) is None


def test_does_not_fire_on_real_postgres_startup_line():
    # Regression test using the real wording from your actual kbdb
    # container startup (via the proliant1 fixtures) - routine startup
    # output must never be flagged as a crash.
    entry = _entry(
        ["2026-07-12 21:10:37.085 UTC [1] LOG:  starting PostgreSQL 18.4 on "
         "x86_64-pc-linux-gnu, compiled by gcc"],
        source="kbdb",
    )
    assert run_rules(entry) is None
