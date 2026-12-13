#!/usr/bin/env python3
import unittest

from release import PACKAGES, check_releases, needs_release, package_file


def release(version, revision="abc", draft=False):
    return {"tag_name": f"openwrt-v{version}-r1", "target_commitish": revision, "draft": draft}


class ReleasePolicy(unittest.TestCase):
    def test_auto_publish_tracks_releases_not_last_commit(self):
        self.assertTrue(needs_release([release("18.0.0")], "19.0.0"))
        self.assertFalse(needs_release([release("19.0.0")], "19.0.0"))
        self.assertFalse(needs_release([release("20.0.0")], "19.0.0"))

    def test_initial_and_incomplete_release_still_need_publication(self):
        self.assertTrue(needs_release([], "18.0.0"))
        self.assertTrue(needs_release([release("18.0.0", draft=True)], "18.0.0"))

    def test_numeric_version_order_and_other_products(self):
        older = release("2.0.0")
        other = {**older, "tag_name": "engine-v222"}
        self.assertIsNone(check_releases([other, older], "openwrt-v10.0.0-r1", "abc"))

    def test_no_downgrade_even_after_partial_deployment(self):
        with self.assertRaisesRegex(ValueError, "behind"):
            check_releases([release("11.0.0")], "openwrt-v10.0.0-r1", "abc")

    def test_write_once_for_drafts_and_published_versions(self):
        for draft in (True, False):
            with self.subTest(draft=draft):
                existing = release("2.0.0", draft=draft)
                self.assertIs(check_releases([existing], existing["tag_name"], "abc"), existing)
                with self.assertRaisesRegex(ValueError, "another revision"):
                    check_releases([existing], existing["tag_name"], "def")

    def test_package_files_include_zapret2_with_upstream_version(self):
        self.assertIn("zapret2", PACKAGES)
        self.assertEqual(package_file("spoofskipper", "35.0.0"), "spoofskipper-35.0.0-r1.apk")
        self.assertRegex(package_file("zapret2", "35.0.0"), r"^zapret2-[0-9.]+-r35\.apk$")


if __name__ == "__main__":
    unittest.main()
