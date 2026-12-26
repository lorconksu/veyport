"""Shared integrity assertions for offline authenticated-context test fixtures."""
import copy


def change_context_fields(test, state, changes):
    """Copy the selected branches and prove every other authority input is intact."""
    def leaves(value, path=()):
        if isinstance(value, dict):
            return {key: leaf for name, item in value.items()
                    for key, leaf in leaves(item, path+(name,)).items()}
        return {path: value}
    expected = copy.deepcopy(leaves(state))
    for path, value in changes:
        parent = state
        for key in path[:-1]:
            parent[key] = copy.deepcopy(parent[key])
            parent = parent[key]
        parent[path[-1]] = copy.deepcopy(value)
        expected[path] = value
    test.assertEqual(leaves(state), expected)


def classic_after_ruby_retirement():
    """Derive the reviewed change from the unchanged 2026-11-16 GitHub capture."""
    import json
    from pathlib import Path

    capture = Path(__file__).parent / 'fixtures/github-main-protection-2022-11-28.json'
    baseline = json.loads(capture.read_bytes())
    status = baseline['required_status_checks']
    status['contexts'].remove('Analyze (ruby)')
    status['checks'].remove({'context': 'Analyze (ruby)', 'app_id': 15368})
    return baseline
