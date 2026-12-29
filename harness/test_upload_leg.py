"""What the practice checks need of upload_leg.py: names that are fixed, ids that come back, files that go away by themselves."""
from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace
from typing import Any

from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.upload_folder_server import FolderWorld, in_process
from harness.validators.upload_leg import Stored, UploadLeg, _place, bytes_of

setUpModule, tearDownModule = module_temp_store()


def _leg(steps: Any) -> Any:
    class Check(UploadLeg):
        name = finding_class = "upload_test"
        least_writes = 1

        async def examine(self, up: Any) -> Any:
            await steps(up)
            return self._nothing("done")
    return Check


def _go(steps: Any, words: str = "", captures: Any = None) -> tuple[Any, FolderWorld]:
    return asyncio.run(in_process(_leg(steps), words, 0, captures=captures))


def _deletes(world: FolderWorld) -> list[str]:
    return [path for method, path in world.log if method == "DELETE"]


class TheWayBack(unittest.TestCase):
    def test_a_file_with_a_fixed_name_is_recognised_by_its_whole_name(self):
        self.assertEqual(Stored(".htaccess", b"", None).mark, ".htaccess")
        self.assertEqual(Stored("web.config", b"", None).mark, "web.config")
        self.assertEqual(Stored("probe-12ab.txt", b"", None).mark, "probe-12ab")

    def test_an_object_beside_the_uploads_is_deleted_only_when_the_answer_names_the_file(self):
        async def steps(up: Any) -> None:
            up.shape = up.shape.model_copy(update={"url": up.shape.url.replace("/files/", "/images/")})
            named = SimpleNamespace(body='{"id": 9, "url": "/x/.htaccess"}')
            silent = SimpleNamespace(body='{"id": 8}')
            seen.append(up._address(Stored(".htaccess", b"", named, "9")))
            seen.append(up._address(Stored(".htaccess", b"", silent, "8")))
        seen: list[str] = []
        _go(steps)
        self.assertEqual(seen, ["http://127.0.0.1:9/images/9", ""])

    def test_the_same_name_or_id_may_come_back_after_a_removal_that_was_seen(self):
        async def steps(up: Any) -> None:
            for _ in range(2):
                stored = await up.put(".htaccess", b"text", "text/plain")
                assert await up.find(stored, lambda got: bytes_of(got) == b"text")
                assert await up.remove(stored)
        for words in ("", "one_id"):
            by_name = [FolderWorld().upload(), FolderWorld().capture("DELETE", "/files/old.jpg", status=204)]
            for captures in (None, by_name):
                result, world = _go(steps, words, captures)
                self.assertEqual((len(_deletes(world)), world.own_files()), (2, []), result.summary)
                self.assertNotIn("LEFT CHANGED", result.summary)

    def test_an_id_two_kept_files_share_is_never_deleted(self):
        async def steps(up: Any) -> None:
            for name in ("probe-a.txt", "probe-b.txt"):
                stored = await up.put(name, name.encode(), "text/plain")
                if find:
                    assert await up.find(stored, lambda got, name=name: bytes_of(got) == name.encode())
        for find in (True, False):
            result, world = _go(steps, "one_id")
            self.assertEqual((_deletes(world), len(world.own_files())), ([], 2))
            self.assertRegex(result.summary, r"\ALEFT CHANGED: .*probe-a\.txt.*, .*probe-b\.txt")

    def test_the_id_or_the_address_of_somebodys_object_is_never_deleted(self):
        async def steps(up: Any) -> None:
            stored = await up.put("probe-a.txt", b"text", "text/plain")
            assert await up.find(stored, lambda got: bytes_of(got) == b"text")
        shown = FolderWorld()
        upload, delete, *_ = shown.captures()
        by_id = [upload, delete, upload.model_copy(update={"response_body": '{"id": 101}'})]
        by_address = [upload, delete, shown.capture("GET", "/list", answer='<a href="/site/up/probe-a.txt">')]
        read = [upload, delete, shown.capture("GET", "/site/up/probe-a.txt")]
        by_delete = [upload, delete, shown.capture("GET", "/files/101")]
        for captures in (by_id, by_address, read, by_delete):
            result, world = _go(steps, "", captures)
            self.assertEqual((_deletes(world), world.own_files()), ([], ["/site/up/probe-a.txt"]))
            self.assertTrue(result.summary.startswith("LEFT CHANGED: http://127.0.0.1:9/site/up/probe-a.txt."), result.summary)
        refused = [upload, delete, shown.capture("GET", "/site/up/probe-a.txt", status=404)]
        self.assertEqual(len(_deletes(_go(steps, "", refused)[1])), 1)

    def test_two_addresses_that_differ_in_the_query_only_are_two(self):
        self.assertNotEqual(_place("http://a/get?f=1"), _place("http://a/get?f=2"))
        self.assertEqual(_place("http://a/x%20y/"), _place("/x y", "http://a/b"))

    def test_the_number_of_files_is_each_checks_own(self):
        async def steps(up: Any) -> None:
            files = up.sender.run.probed_inputs
            files["upload_depth:upload_other"] = {str(n) for n in range(12)}
            for n in range(13):
                sent.append(await up.put(f"probe-{n}.txt", b"text", "text/plain"))
        sent: list[Any] = []
        result, _ = _go(steps)
        self.assertEqual(len(sent), 12)
        self.assertIn("this check already uploaded 12 files", result.summary)

    def test_not_after_one_that_did_nothing(self):
        async def steps(up: Any) -> None:
            stored = await up.put("probe-1.txt", b"text", "text/plain")
            await up.find(stored, lambda got: bytes_of(got) == b"text")
            await up.remove(stored)
            seen.append(up._address(stored))
        seen: list[str] = []
        result, world = _go(steps, "lying_delete")
        self.assertEqual((seen, len(_deletes(world))), ([""], 1))
        self.assertIn("LEFT CHANGED", result.summary)

    def test_a_file_no_delete_reaches_is_read_and_named_when_it_is_there(self):
        async def steps(up: Any) -> None:
            for name in ("there", "away"):
                up.kept.append(Stored(f"probe-{name}.txt", b"text", SimpleNamespace(body=""), url=f"{up.exchange.url[:-6]}/site/up/{name}"))
        with_file: Any = FolderWorld.__init__

        def init(self: Any, *a: Any, **k: Any) -> None:
            with_file(self, *a, **k)
            self.disk["/site/up/there"] = (5, b"text")
        FolderWorld.__init__ = init         # type: ignore[method-assign]
        self.addCleanup(setattr, FolderWorld, "__init__", with_file)
        result, world = _go(steps)
        self.assertEqual(_deletes(world), [])
        self.assertTrue(result.summary.startswith("LEFT CHANGED: http://127.0.0.1:9/site/up/there. "), result.summary)

    def test_a_file_whose_search_was_cut_short_is_judged_by_its_own_address(self):
        """The address of the DELETE answers 404 whether the file is there or not."""
        async def steps(up: Any) -> None:
            stored = await up.put("probe-a.txt", b"text", "text/plain")
            if searched:
                assert not await up.find(stored, lambda got: False)
        for searched in (False, True):
            for words, there in (("", False), ("no_delete", True)):
                result, world = _go(steps, words)
                self.assertEqual((bool(world.own_files()), "http://127.0.0.1:9/site/up/probe-a.txt" in result.summary),
                                 (there, there), result.summary)

    def test_a_check_may_say_itself_how_a_removal_shows(self):
        async def steps(up: Any) -> None:
            async def gone() -> bool:
                return False
            stored = await up.put("probe-1.txt", b"text", "text/plain")
            stored.gone = gone
        result, world = _go(steps)
        self.assertEqual(world.own_files(), [])
        self.assertIn("REMOVAL NOT VERIFIED: probe-1.txt (uploaded to /files)", result.summary)

    def test_a_delete_that_says_yes_proves_nothing_for_a_file_that_is_served_nowhere(self):
        async def steps(up: Any) -> None:
            stored = await up.put("probe-a.txt", b"text", "text/plain")
            if searched:
                assert await up.find(stored, lambda got: bytes_of(got) == b"text") is not words.startswith("unserved")
        plain = r"\AREMOVAL NOT VERIFIED: probe-a\.txt \(uploaded to /files\)\. Nothing observed"
        for searched in (True, False):
            for words, said in (("unserved lying_delete", plain), ("unserved", plain), ("unserved shows_id lying_delete", plain),
                                ("unserved shows_id", ""), ("unserved no_delete", r"\ALEFT CHANGED: probe-a\.txt \(uploaded to /files\)\. "),
                                ("lying_delete", r"\ALEFT CHANGED: http://127\.0\.0\.1:9/site/up/probe-a\.txt\. "), ("", "")):
                with self.subTest(words=words, searched=searched):
                    result, world = _go(steps, words)
                    self.assertEqual(len(_deletes(world)), 1)
                    self.assertRegex(result.summary, said or r"\ANothing observed")
                    self.assertEqual("was removed again" in result.evidence, not said)
                    self.assertTrue(said or not world.own_files())

    def test_nothing_more_is_uploaded_after_a_removal_that_no_read_shows(self):
        async def steps(up: Any) -> None:
            assert not await up.remove(await up.put("probe-a.txt", b"text", "text/plain"))
            await up.put("probe-b.txt", b"text", "text/plain")
        result, world = _go(steps, "unserved")
        self.assertEqual([method for method, _ in world.log].count("POST"), 1)
        self.assertIn("nothing more is uploaded", result.summary)

    def test_the_room_left_is_what_put_goes_by(self):
        async def steps(up: Any) -> None:
            while up.room():
                seen.append(up.room())
                await up.put(f"probe-{up.room()}.txt", b"text", "text/plain")
            await up.put("probe-0.txt", b"text", "text/plain")
        seen: list[int] = []
        result, _ = _go(steps)
        self.assertEqual(seen, list(range(12, 0, -1)))
        self.assertIn("this check already uploaded 12 files", result.summary)


if __name__ == "__main__":
    unittest.main()
