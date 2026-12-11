// Test cases for berite.csharp.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public class ShopController : Controller
{
    private readonly ShopDb _db;
    private readonly SqlConnection _connection;

    public IActionResult Search(string name, int page)
    {
        // ruleid: berite.csharp.sql-injection
        var cmd = new SqlCommand("SELECT * FROM items WHERE name = '" + name + "'", _connection);
        // ok: berite.csharp.sql-injection
        var cmd2 = new SqlCommand("SELECT * FROM items WHERE name = @name", _connection);
        cmd2.Parameters.AddWithValue("@name", name);
        // ok: berite.csharp.sql-injection
        cmd2.CommandText = "SELECT * FROM items LIMIT 10 OFFSET " + page;
        return View();
    }

    [HttpPost]
    public async Task<IActionResult> Remove([FromForm] OrderForm form)
    {
        // ruleid: berite.csharp.sql-injection
        await _db.Database.ExecuteSqlRawAsync($"DELETE FROM orders WHERE code = '{form.Code}'");
        // ok: berite.csharp.sql-injection
        await _db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM orders WHERE code = {form.Code}");
        return Ok();
    }

    public IActionResult Sorted()
    {
        string order = Request.Query["sort"];
        // ruleid: berite.csharp.sql-injection
        var rows = _db.Items.FromSqlRaw("SELECT * FROM items ORDER BY " + order).ToList();
        // ruleid: berite.csharp.sql-injection
        var list = _connection.Query<Item>(string.Format("SELECT * FROM items WHERE tag = '{0}'", order));
        // ok: berite.csharp.sql-injection
        var safe = _connection.Query<Item>("SELECT * FROM items WHERE tag = @tag", new { tag = order });
        var id = int.Parse(Request.Query["id"]);
        // ok: berite.csharp.sql-injection
        var one = _db.Items.FromSqlRaw("SELECT * FROM items WHERE id = " + id).ToList();
        return View(rows);
    }
}

public partial class Lookup : System.Web.UI.Page
{
    protected void btnFind_Click(object sender, EventArgs e)
    {
        var cmd = new SqlCommand();
        // ruleid: berite.csharp.sql-injection
        cmd.CommandText = "SELECT email FROM users WHERE name = '" + txtName.Text + "'";
        // ruleid: berite.csharp.sql-injection
        var da = new SqlDataAdapter("SELECT * FROM users WHERE id = " + Request.QueryString["id"], conn);
    }
}

public class Report
{
    public void Run(string table)
    {
        // ok: berite.csharp.sql-injection
        var cmd = new SqlCommand("SELECT * FROM " + table, conn);
    }
}
