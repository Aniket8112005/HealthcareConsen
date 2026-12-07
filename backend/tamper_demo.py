import sqlite3
from pathlib import Path

database = Path(__file__).resolve().parent / "data" / "healthcare.db"
record_id = input("Paste the new synthetic record ID: ").strip()

connection = sqlite3.connect(database)
row = connection.execute(
    "SELECT salt FROM records WHERE record_id = ?",
    (record_id,),
).fetchone()

if row is None:
    connection.close()
    print("Record ID not found. Check that you copied the new ID.")
else:
    changed_salt = bytearray(row[0])
    changed_salt[0] ^= 1
    connection.execute(
        "UPDATE records SET salt = ? WHERE record_id = ?",
        (bytes(changed_salt), record_id),
    )
    connection.commit()
    connection.close()
    print("Synthetic record salt altered for the tamper demonstration.")