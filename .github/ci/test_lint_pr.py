"""Runs lint-pr.sh on throw-away repositories: a good pull request passes;
a title of 73+ characters, a title with no type and a body line over 100
characters each fail."""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "lint-pr.sh")
HAVE = shutil.which("commitlint") is not None

GOOD_TITLE = "feat(ports): name msrpc and nfs"
GOOD_BODY = "Six services that were a guess are now named from what they say.\n\nCloses #1"


def git(cwd, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True,
                          capture_output=True, text=True).stdout.strip()


@unittest.skipUnless(HAVE or os.environ.get("CI"), "commitlint is not installed")
class LintPR(unittest.TestCase):
    def setUp(self):
        # On CI the tool must be there: a skip would hide a broken check.
        self.assertTrue(HAVE, "commitlint is not installed")
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        git(self.dir, "init", "-q")
        git(self.dir, "commit", "-q", "--allow-empty", "-m", "chore: base")
        self.base = git(self.dir, "rev-parse", "HEAD")

    def branch(self, *messages):
        for m in messages:
            git(self.dir, "commit", "-q", "--allow-empty", "-m", m)
        return git(self.dir, "rev-parse", "HEAD")

    def lint(self, title, head):
        env = dict(os.environ, PR_TITLE=title)
        return subprocess.run(["bash", SCRIPT, "7", self.base, head], cwd=self.dir,
                              env=env, capture_output=True, text=True)

    def test_good_title_and_body_pass(self):
        head = self.branch(GOOD_TITLE + "\n\n" + GOOD_BODY)
        r = self.lint(GOOD_TITLE, head)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_long_title_fails(self):
        title = "feat(ports): " + "x" * 60  # 73 characters; " (#7)" makes 78
        self.assertEqual(len(title), 73)
        head = self.branch(GOOD_TITLE)
        r = self.lint(title, head)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("header must not be longer than 72", r.stdout)

    def test_title_that_fits_only_without_the_number_fails(self):
        # 70 characters pass alone; the " (#7)" the merge adds makes 75.
        title = "feat(ports): " + "x" * 57
        self.assertEqual(len(title), 70)
        head = self.branch(GOOD_TITLE)
        r = self.lint(title, head)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("header must not be longer than 72", r.stdout)

    def test_title_without_type_fails(self):
        head = self.branch(GOOD_TITLE)
        r = self.lint("name msrpc and nfs", head)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("type may not be empty", r.stdout)

    def test_body_line_over_limit_fails(self):
        head = self.branch(GOOD_TITLE + "\n\n" + "word " * 25)
        r = self.lint(GOOD_TITLE, head)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("body's lines must not be longer than 100", r.stdout)

    def test_footer_without_blank_line_fails(self):
        head = self.branch(GOOD_TITLE + "\n\nWhy it changed.\nCloses #1")
        r = self.lint(GOOD_TITLE, head)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("footer must have leading blank line", r.stdout)

    def test_bad_later_commit_fails(self):
        head = self.branch(GOOD_TITLE, "Fix the thing")
        r = self.lint(GOOD_TITLE, head)
        self.assertNotEqual(r.returncode, 0)

    def test_first_commit_body_is_the_one_linted(self):
        # The second commit's long body line is no part of the squash body, but
        # the branch's own commit check still rejects it.
        head = self.branch(GOOD_TITLE, "fix(ports): ok subject\n\n" + "word " * 25)
        r = self.lint(GOOD_TITLE, head)
        self.assertNotEqual(r.returncode, 0)
        squash, _, branch = r.stdout.partition("commits of the branch:")
        self.assertNotIn("\u2716", squash)
        self.assertIn("body's lines must not be longer than 100", branch)

    def test_title_with_shell_characters_is_data(self):
        head = self.branch(GOOD_TITLE)
        r = self.lint('fix: "$(touch pwned)" `id`', head)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "pwned")))


if __name__ == "__main__":
    unittest.main()
