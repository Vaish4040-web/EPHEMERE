"""Run locally with python -m demo.create_admin after the first launcher setup."""
from getpass import getpass

from pydantic import ValidationError

from api.common.config import Settings
from api.gateway.companies import provision_admin
from api.gateway.db import init_db


def main():
    path = Settings.from_env().data_dir / "ephemere.db"
    init_db(path)
    name = input("New admin username (3-30 letters, digits or underscores, start with a letter): ")
    password = getpass("New admin passphrase (15-128 characters, input hidden): ")
    if password != getpass("Confirm passphrase: "):
        raise SystemExit("Passphrases did not match.")
    try:
        provision_admin(path, name, password)
    except ValidationError:
        raise SystemExit("Check the username and passphrase lengths.") from None
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    print("Administrator created. Use the normal EPHEMERE sign-in page.")


if __name__ == "__main__":
    main()
