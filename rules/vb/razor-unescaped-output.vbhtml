<!-- Test cases for berite.vb.razor-unescaped-output (opengrep --test). AGPL-3.0, see LICENSE. -->
@ModelType ProductPage

<h1>@Model.Title</h1>
<!-- ruleid: berite.vb.razor-unescaped-output -->
<div class="notice">@Html.Raw(ViewBag.Notice)</div>
<!-- ruleid: berite.vb.razor-unescaped-output -->
<p>@Html.Raw(Request.QueryString("q"))</p>
<!-- ok: berite.vb.razor-unescaped-output -->
<div class="description">@Model.Description</div>
<!-- ok: berite.vb.razor-unescaped-output -->
<div class="description">@Html.Raw(Model.Description)</div>
<!-- ok: berite.vb.razor-unescaped-output -->
@Html.Raw("<br/>")
