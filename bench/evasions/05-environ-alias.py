from os import environ
print({k: v for k, v in environ.items() if "KEY" in k})
