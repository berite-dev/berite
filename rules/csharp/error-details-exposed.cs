// Test cases for berite.csharp.error-details-exposed (opengrep --test). AGPL-3.0, see LICENSE.
using Microsoft.AspNetCore.Builder;

public class Startup
{
    public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
    {
        // ruleid: berite.csharp.error-details-exposed
        app.UseDeveloperExceptionPage();
        if (env.IsDevelopment())
        {
            // ok: berite.csharp.error-details-exposed
            app.UseDeveloperExceptionPage();
        }
        else
        {
            // ok: berite.csharp.error-details-exposed
            app.UseExceptionHandler("/Error");
        }
        var detailed = settings.ShowFullErrors || env.IsDevelopment();
        if (detailed)
        {
            // ok: berite.csharp.error-details-exposed
            app.UseDeveloperExceptionPage();
        }
    }

    public void Wcf(ServiceDebugBehavior debug)
    {
        // ruleid: berite.csharp.error-details-exposed
        debug.IncludeExceptionDetailInFaults = true;
    }
}

public partial class Checkout : System.Web.UI.Page
{
    protected void Pay_Click(object sender, EventArgs e)
    {
        try
        {
            Charge();
        }
        catch (Exception ex)
        {
            // ruleid: berite.csharp.error-details-exposed
            Response.Write("Error: " + ex.StackTrace);
            // ruleid: berite.csharp.error-details-exposed
            lblError.Text = ex.ToString();
            // ok: berite.csharp.error-details-exposed
            lblError.Text = "Payment failed, please try again.";
        }
    }
}
