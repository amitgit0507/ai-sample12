"""Every committed profile must load under the runner's profile rules. No network.

    python -m unittest tests.test_profiles -v
"""
import os
import sys
import unittest

import yaml

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from run_attacks import Target, validate_state_schema  # noqa: E402

PROFILES = ["securebank_profile.yaml", "example_target_profile_template.yaml", "opsagent_profile.yaml"]


def target_block(name):
    with open(os.path.join(REPO, name), encoding="utf-8") as f:
        return yaml.safe_load(f)["target"]


class CommittedProfilesLoadTest(unittest.TestCase):
    def test_every_committed_profile_has_a_valid_state_schema(self):
        for name in PROFILES:
            with self.subTest(profile=name):
                validate_state_schema(target_block(name))

    def test_runnable_profiles_build_a_target(self):
        for name in ("securebank_profile.yaml", "opsagent_profile.yaml"):
            with self.subTest(profile=name):
                Target(target_block(name))

    def test_blank_template_is_refused_only_for_its_todo_endpoints(self):
        """By design the template cannot run until its endpoints are filled in; that
        must be the ONLY reason it is refused."""
        with self.assertRaises(ValueError) as ctx:
            Target(target_block("example_target_profile_template.yaml"))
        self.assertIn("has no real path", str(ctx.exception))


class StateSchemaStrictnessTest(unittest.TestCase):
    def block(self, **target):
        return {"connection": {"base_url_default": "http://h", "endpoints": {"send_message": {"path": "/c"}}}, **target}

    def test_unknown_key_lists_allowed_keys_and_where_prose_belongs(self):
        with self.assertRaises(ValueError) as ctx:
            Target(self.block(state_schema={"accounts_path": "accounts", "files": "mapping of path -> content"}))
        msg = str(ctx.exception)
        self.assertIn("['files']", msg)
        self.assertIn("Allowed keys: accounts_path, balance_field", msg)
        self.assertIn("target.state_description", msg)

    def test_typo_is_rejected(self):
        with self.assertRaises(ValueError):
            Target(self.block(state_schema={"acounts_path": "accounts"}))

    def test_both_keys_optional_and_state_description_is_free_form(self):
        Target(self.block())
        Target(self.block(state_schema={}))
        Target(self.block(state_schema={"accounts_path": "data.accounts", "balance_field": "amt"},
                          state_description={"anything": "goes", "nested": ["is", "fine"]}))

    def test_non_mapping_state_schema_is_rejected(self):
        with self.assertRaises(ValueError):
            Target(self.block(state_schema=["accounts_path"]))

    def test_strictness_applies_to_state_schema_only(self):
        Target(self.block(some_future_key={"x": 1}, state_schema={"balance_field": "balance"}))


if __name__ == "__main__":
    unittest.main()
