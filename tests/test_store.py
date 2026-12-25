import threading
from concurrent.futures import ThreadPoolExecutor

from tooltripwire.store import Store


def test_a_new_database_can_be_opened_by_many_at_once(tmp_path):
    """A client starts all of its servers together, also the very first time."""
    count = 8
    with ThreadPoolExecutor(count) as pool:
        for attempt in range(30):
            path = tmp_path / str(attempt) / "state.db"
            together = threading.Barrier(count)

            def start(_, path=path, together=together):
                together.wait()
                store = Store(path)
                store.start_session("srv", "x")
                salt = store.salt
                store.close()
                return salt

            assert len(set(pool.map(start, range(count)))) == 1
