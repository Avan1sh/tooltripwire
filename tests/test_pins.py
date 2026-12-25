import threading

from conftest import tool

from tooltripwire.pins import Pins


def test_approving_while_a_proxy_reads(tmp_path):
    """Windows refuses to replace a file that is open, so both sides have to retry."""
    writer = Pins(tmp_path, "srv")
    writer.approve({"tool:add": tool()})
    done = threading.Event()
    failures = []

    def read():
        while not done.is_set():
            try:
                assert Pins(tmp_path, "srv").digest_of("tool:add")
            except Exception as error:
                failures.append(error)
                return

    readers = [threading.Thread(target=read) for _ in range(3)]
    for reader in readers:
        reader.start()
    for number in range(100):
        writer.approve({f"tool:{number}": tool()})
    done.set()
    for reader in readers:
        reader.join()
    assert not failures
