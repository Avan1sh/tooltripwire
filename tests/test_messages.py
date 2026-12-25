from tooltripwire.messages import Tracker


def test_ids_are_matched_by_type_and_by_sender():
    tracker = Tracker()
    tracker.describe("client", b'{"id":1,"method":"tools/call","params":{"name":"add"}}')
    tracker.describe("client", b'{"id":"1","method":"tools/list"}')
    tracker.describe("server", b'{"id":1,"method":"roots/list"}')

    assert tracker.describe("server", b'{"id":"1","result":{}}').method == "tools/list"
    assert tracker.describe("client", b'{"id":1,"result":{}}').method == "roots/list"
    answer = tracker.describe("server", b'{"id":1,"error":{}}')
    assert (answer.kind, answer.method, answer.tool) == ("error", "tools/call", "add")
    assert answer.latency_ms is not None


def test_unmatched_and_cancelled_answers_have_no_latency():
    tracker = Tracker()
    assert tracker.describe("server", b'{"id":9,"result":{}}').latency_ms is None
    tracker.describe("client", b'{"id":2,"method":"x"}')
    tracker.describe("client", b'{"method":"notifications/cancelled","params":{"requestId":2}}')
    assert tracker.describe("server", b'{"id":2,"result":{}}').latency_ms is None


def test_odd_shapes_do_not_raise():
    tracker = Tracker()
    for line in (b"3", b"null", b"{}", b'{"id":[1],"method":"x","params":[1]}', b'{"method":5}'):
        tracker.describe("client", line)
