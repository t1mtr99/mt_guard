"""One usual location per user.

Earlier versions let a user type any number of places. Only the first one is kept (the one entered first), and
written with the wilaya's official name when it names one. A unique index then makes a second place impossible,
whatever the channel. REQUIRE_BACKUP: a verified backup is made first, so the removed places stay recoverable.
"""
from __future__ import annotations

REQUIRE_BACKUP = True


def upgrade(conn):
    from app.services.geo import wilaya_of
    conn.execute("""DELETE FROM user_usual_location WHERE position > (
                        SELECT MIN(l.position) FROM user_usual_location l WHERE l.user_id = user_usual_location.user_id)""")
    for r in conn.execute("SELECT user_id, location FROM user_usual_location").fetchall():
        conn.execute("UPDATE user_usual_location SET position = 0, location = ? WHERE user_id = ?",
                     (wilaya_of(r[1]) or r[1], r[0]))
    conn.execute("CREATE UNIQUE INDEX ux_user_one_usual_location ON user_usual_location(user_id)")
