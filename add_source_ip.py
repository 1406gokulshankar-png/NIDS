from sqlalchemy import inspect, text
from app import app
from database import db, Alert

with app.app_context():
    table = Alert.__tablename__
    columns = [c["name"] for c in inspect(db.engine).get_columns(table)]
    if "source_ip" in columns:
        print("Column already exists.")
    else:
        with db.engine.begin() as conn:
            conn.execute(text(f"ALTER TABLE {table} ADD COLUMN source_ip VARCHAR(45)"))
        print("Added source_ip column.")