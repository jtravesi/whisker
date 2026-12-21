def view(request, cursor, User):
    user_id = request.GET["id"]
    # ruleid: py-sqli-string-building
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    # ruleid: py-sqli-string-building
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % request.GET["name"])
    # ruleid: py-sqli-string-building
    cursor.execute("DELETE FROM t WHERE id = {}".format(user_id))
    # ruleid: py-sqli-string-building
    User.objects.raw("SELECT * FROM auth_user WHERE id = " + user_id)
    # ok: py-sqli-string-building
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    # ok: py-sqli-string-building
    cursor.execute("SELECT 1")
    # ok: py-sqli-string-building
    print(f"user {user_id}")
