import os
import glob

def find_gemini_data():
    search_paths = [
        r"C:\Users\Chris\.gemini",
        r"C:\Users\Chris\AppData\Roaming\Antigravity",
        r"C:\Users\Chris\AppData\Local\Antigravity",
        r"C:\Users\Chris\AppData\Roaming\Google",
        r"C:\Users\Chris\AppData\Local\Google"
    ]
    
    found_files = []
    
    for base in search_paths:
        if not os.path.exists(base):
            continue
        print(f"Searching base: {base}")
        for root, dirs, files in os.walk(base):
            for file in files:
                if file.endswith(('.json', '.jsonl', '.db', '.log', '.txt')) and ('chat' in file.lower() or 'conv' in file.lower() or 'trans' in file.lower() or 'log' in file.lower() or 'session' in file.lower()):
                    full_p = os.path.join(root, file)
                    try:
                        sz = os.path.getsize(full_p)
                        found_files.append((full_p, sz))
                    except Exception:
                        pass

    print(f"\nFound {len(found_files)} potential chat/transcript files:")
    for fp, sz in sorted(found_files, key=lambda x: x[1], reverse=True)[:30]:
        print(f"  [{sz/1024:.1f} KB] {fp}")

if __name__ == "__main__":
    find_gemini_data()
