package uga.cs4370.triagedb.services;

import java.sql.SQLException;
import java.util.Locale;
import java.util.OptionalLong;

import javax.sql.DataSource;

import org.springframework.stereotype.Service;

@Service
public class AnalystAuthService {

    private final DataSource dataSource;

    public AnalystAuthService(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public boolean register(String fullName, String email, char[] password)
            throws SQLException {
        String sql = """
            INSERT INTO analyst (full_name, email, password_hash)
            VALUES (?, ?, ?)
            """;

        String passwordHash = PasswordHasher.hash(password);

        try (var connection = dataSource.getConnection();
             var statement = connection.prepareStatement(sql)) {
            statement.setString(1, fullName.strip());
            statement.setString(2, normalizeEmail(email));
            statement.setString(3, passwordHash);
            statement.executeUpdate();
            return true;
        } catch (SQLException e) {
            if (e.getErrorCode() == 1062) {
                return false;
            }
            throw e;
        }
    }

    public OptionalLong authenticate(String email, char[] password)
            throws SQLException {
        String sql = """
            SELECT analyst_id, password_hash
            FROM analyst
            WHERE email = ?
            """;

        long analystId;
        String storedHash;

        try (var connection = dataSource.getConnection();
             var statement = connection.prepareStatement(sql)) {
            statement.setString(1, normalizeEmail(email));

            try (var result = statement.executeQuery()) {
                if (!result.next()) {
                    return OptionalLong.empty();
                }
                analystId = result.getLong("analyst_id");
                storedHash = result.getString("password_hash");
            }
        }

        if (PasswordHasher.matches(password, storedHash)) {
            return OptionalLong.of(analystId);
        }
        return OptionalLong.empty();
    }

    private static String normalizeEmail(String email) {
        return email.strip().toLowerCase(Locale.ROOT);
    }
}