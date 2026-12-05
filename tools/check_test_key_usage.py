"""Production kodunda test anahtarlarının etkinleştirilmesini engelleyen statik kontrol.

`allow_test_keys` argümanı yalnızca testlerde True olabilir. Test dışı kodda izin verilen
tek değerler sabit False veya aynı adlı bir parametrenin aktarılmasıdır (kütüphane içi
geçiş). Diğer her kullanım (True, değişken, ifade, **kwargs ile verilen sözlük anahtarı)
CI'da hata olarak raporlanır.

Kullanım: python tools/check_test_key_usage.py [kök_dizin]
"""
import ast
import sys
from pathlib import Path

KEYWORD = "allow_test_keys"
SKIP_DIRS = {"tests", ".venv", "venv", "__pycache__", ".git", "node_modules"}


def is_test_file(path, root):
    rel = path.relative_to(root)
    return any(part in SKIP_DIRS for part in rel.parts[:-1]) or rel.name.startswith("test_") or rel.name == "tests.py"


def allowed(value):
    # Sabit False veya parametre geçişi (allow_test_keys=allow_test_keys) kabul edilir
    if isinstance(value, ast.Constant) and value.value is False:
        return True
    return isinstance(value, ast.Name) and value.id == KEYWORD


def violations(root):
    root = Path(root).resolve()
    found = []
    for path in sorted(root.rglob("*.py")):
        if is_test_file(path, root):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == KEYWORD and not allowed(node.value):
                found.append(f"{path.relative_to(root)}:{node.value.lineno}: {KEYWORD} must not be enabled outside tests")
            # {"allow_test_keys": True} sözlüğü **kwargs ile aktarılarak kontrol atlatılamasın
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and key.value == KEYWORD and not allowed(value):
                        found.append(f"{path.relative_to(root)}:{key.lineno}: {KEYWORD} must not be enabled outside tests")
    return found


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    found = violations(root)
    for line in found:
        print(line)
    print(f"{KEYWORD} check: {'FAILED' if found else 'ok'} ({len(found)} violation(s))")
    sys.exit(1 if found else 0)


if __name__ == "__main__":
    main()
