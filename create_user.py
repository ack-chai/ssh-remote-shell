"""Quick CLI to add a user to users.json"""
import argparse
import getpass
from auth import UserStore


def main():
    parser = argparse.ArgumentParser(description="Create/update an SSH-RS user")
    parser.add_argument("username")
    parser.add_argument("--users-file", default="users.json")
    args = parser.parse_args()

    password = getpass.getpass(f"Password for {args.username}: ")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        print("Passwords do not match.")
        return 1

    store = UserStore(args.users_file)
    store.add_user(args.username, password)
    print(f"User '{args.username}' saved to {args.users_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
