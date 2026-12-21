import java.sql.*;

class UserDao {
    ResultSet find(Connection conn, String id) throws SQLException {
        Statement stmt = conn.createStatement();
        // ruleid: java-sqli-string-building
        ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
        // ruleid: java-sqli-string-building
        PreparedStatement ps = conn.prepareStatement(String.format("SELECT * FROM t WHERE n = '%s'", id));
        // ok: java-sqli-string-building
        PreparedStatement safe = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        safe.setString(1, id);
        // ok: java-sqli-string-building
        ResultSet all = stmt.executeQuery("SELECT * FROM users");
        return rs;
    }
}
