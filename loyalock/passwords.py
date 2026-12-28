"""One password check for every secure sign-in, which takes the same time either way."""
import secrets

from werkzeug.security import check_password_hash, generate_password_hash

# Checked when there is no such account. Nobody can sign in with it: the password is random.
NO_ACCOUNT = generate_password_hash(secrets.token_urlsafe(32))


def password_matches(row, password):
    """True if the account exists and the password is right.

    Checking a hash is slow on purpose. If unknown accounts skipped it, the faster
    answer would tell an attacker which accounts are real."""
    correct = check_password_hash(row["password_hash"] if row is not None else NO_ACCOUNT, password)
    return row is not None and correct
