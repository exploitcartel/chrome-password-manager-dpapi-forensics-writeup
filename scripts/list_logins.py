import sys, sqlite3
db = sqlite3.connect(sys.argv[1])
print('%-3s %-28s %-15s %s' % ('id', 'origin_url', 'username_value', 'password_value (encrypted)'))
for rid, url, user, pw in db.execute('select rowid, origin_url, username_value, password_value from logins'):
    print('%-3d %-28s %-15s %s...  (%d bytes, v10 = AES-256-GCM)' % (rid, url, user, pw[:12].hex(), len(pw)))
