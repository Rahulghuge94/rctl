import secrets


def generate_auth_token():
    return secrets.token_urlsafe(32)


if __name__ == "__main__":
    print(generate_auth_token())
