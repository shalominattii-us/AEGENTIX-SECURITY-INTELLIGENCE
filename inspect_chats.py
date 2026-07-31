import sqlite3
import glob
import os
import json

def inspect():
    db_files = glob.glob(r"C:\Users\Chris\.gemini\antigravity\conversations\*.db")
    print(f"Found {len(db_files)} DB files: {db_files}")

    for db_path in db_files:
        print("\n" + "="*60)
        print(f"DATABASE: {os.path.basename(db_path)}")
        print("="*60)
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = [t[0] for t in cursor.fetchall()]
        print("Tables:", tables)

        for table in tables:
            cursor.execute(f"PRAGMA table_info('{table}');")
            cols = [col[1] for col in cursor.fetchall()]
            cursor.execute(f"SELECT COUNT(*) FROM '{table}';")
            count = cursor.fetchone()[0]
            print(f"\nTable '{table}' ({count} rows) | Columns: {cols}")
            
            # Sample 3 rows
            cursor.execute(f"SELECT * FROM '{table}' LIMIT 3;")
            rows = cursor.fetchall()
            for r in rows:
                str_r = str(r)
                if len(str_r) > 300:
                    str_r = str_r[:300] + "... [truncated]"
                print("  Sample:", str_r)
                
        conn.close()

if __name__ == "__main__":
    inspect()
