import pytest

from tooltripwire.messages import parse


@pytest.mark.parametrize(
    ("line", "kind"),
    [
        (b'{"id":1,"method":"x"}', "request"),
        (b'{"id":"a","method":"x","params":{}}\r\n', "request"),
        (b'{"method":"x"}', "notification"),
        (b'{"id":1,"result":null}', "response"),
        (b'{"id":null,"error":{}}', "error"),
    ],
)
def test_valid_messages(line, kind):
    assert parse(line).kind == kind


@pytest.mark.parametrize(
    "line",
    [
        b"",
        b"starting server...",
        b"[1]",
        b'[{"method":"x"}]',
        b"\xff\xfe",
        '{"method":"x"}'.encode("utf-16"),
        b'{"id":1,"result":{"tools":[]},"result":{"tools":[{}]}}',
        b'{"id":1,"result":{"a":1,"a":2}}',
        b'{"id":1,"result":{},"method":"ping"}',
        b'{"id":1}',
        b'{"id":1.0,"method":"x"}',
        b'{"id":true,"method":"x"}',
        b'{"id":[1],"method":"x"}',
        b'{"id":1,"method":"x","params":[1]}',
        b'{"id":1,"method":5}',
        b'{"id":1,"method":"tools/call","params":{}}',
        b'{"id":1,"method":"tools/call","params":{"name":5}}',
        b'{"id":1,"result":NaN}',
        b"[" * 100_000,
    ],
)
def test_ambiguous_or_malformed_messages(line):
    message = parse(line)
    assert message.kind == "invalid"
    assert message.problem
