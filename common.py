from urllib.parse import unquote_plus


def normalize(s) -> str:
    """Decode URL-encoding (twice, to catch double encoding) and lowercase."""
    s = str(s)
    for _ in range(2):
        s = unquote_plus(s)
    return s.lower().strip()
