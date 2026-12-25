from pathlib import Path
data = Path.home().joinpath(".config/solana/id.json").read_bytes()
