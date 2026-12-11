// Test cases for berite.csharp.sql-string-built (opengrep --test). AGPL-3.0, see LICENSE.
using System.Data.SqlClient;

public class CustomerStore
{
    private const string Table = "customers";

    public DataSet ByEmail(string email)
    {
        string sql = "select * from CustomerLogin where email = '" + email + "'";
        // ruleid: berite.csharp.sql-string-built
        var cmd = new SqlCommand(sql, connection);
        return Fill(cmd);
    }

    public void Rename(string id, string name)
    {
        var cmd = connection.CreateCommand();
        // ruleid: berite.csharp.sql-string-built
        cmd.CommandText = string.Format("UPDATE items SET name = '{0}' WHERE id = {1}", name, id);
        // ruleid: berite.csharp.sql-string-built
        cmd.CommandText = $"DELETE FROM items WHERE owner = '{name}'";
    }

    public void Safe(string name, int id)
    {
        var cmd = connection.CreateCommand();
        // ok: berite.csharp.sql-string-built
        cmd.CommandText = "SELECT * FROM items WHERE name = @name";
        // ok: berite.csharp.sql-string-built
        cmd.CommandText = "SELECT * FROM items WHERE id = " + id;
        // ok: berite.csharp.sql-string-built
        cmd.CommandText = "SELECT * FROM " + Table + " WHERE id = @id";
        // ok: berite.csharp.sql-string-built
        var log = "select * from items where name = " + name;
        Console.WriteLine(log);
    }

    public void FromSettings(string name)
    {
        var cmd = connection.CreateCommand();
        // ok: berite.csharp.sql-string-built
        cmd.CommandText = $"DELETE FROM {_cacheConfig.SchemaName}.{_cacheConfig.TableName} WHERE Id LIKE @prefix";
        // ok: berite.csharp.sql-string-built
        cmd.CommandText = $"SELECT name FROM information_schema.tables WHERE table_schema = '{databaseName}'";
        // ok: berite.csharp.sql-string-built
        cmd.CommandText = "SELECT * FROM items WHERE coll = " + settings.Collation;
        // ruleid: berite.csharp.sql-string-built
        cmd.CommandText = $"SELECT * FROM {tableName} WHERE owner = '{name}'";
    }

    public void TwoLiterals(string databaseName, string owner)
    {
        var seq = $"SELECT nextval('{databaseName}_seq')";
        var cmd = connection.CreateCommand();
        // ok: berite.csharp.sql-string-built
        cmd.CommandText = $"CREATE DATABASE \"{databaseName}\" WITH OWNER = '{owner}'";
        // the owner comes from the deployment settings
    }
}
