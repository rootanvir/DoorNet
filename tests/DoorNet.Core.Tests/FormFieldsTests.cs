using DoorNet.Core.Formatting;

namespace DoorNet.Core.Tests;

public sealed class FormFieldsTests
{
    [Fact]
    public void ParsesUrlEncodedFormAndMarksAspnetHiddenFields()
    {
        const string body =
            "__VIEWSTATE=abc%2Fdef&__EVENTVALIDATION=xyz&tbUsername=admin&tbPassword=Secret%211&cbPersistCookie=on";

        var fields = FormFields.Parse(body, "application/x-www-form-urlencoded");

        Assert.Equal(5, fields.Count);
        Assert.True(fields.Single(field => field.Name == "__VIEWSTATE").IsHidden);
        Assert.True(fields.Single(field => field.Name == "__EVENTVALIDATION").IsHidden);
        Assert.False(fields.Single(field => field.Name == "tbUsername").IsHidden);
        Assert.Equal("Secret!1", fields.Single(field => field.Name == "tbPassword").Value);
    }

    [Fact]
    public void SummaryKeepsCredentialsAndDropsHiddenFields()
    {
        const string body =
            "__VIEWSTATE=abc&__EVENTVALIDATION=xyz&btnLogin=Login&tbUsername=admin&tbPassword=Secret123%21";

        var summary = FormFields.Summarize(body, "application/x-www-form-urlencoded");

        Assert.DoesNotContain("__VIEWSTATE", summary);
        Assert.DoesNotContain("__EVENTVALIDATION", summary);
        Assert.Contains("tbUsername=admin", summary);
        Assert.Contains("tbPassword=Secret123!", summary);
        Assert.StartsWith("tbPassword", summary);
    }

    [Fact]
    public void DisplayViewCollapsesHiddenFields()
    {
        const string body = "__VIEWSTATE=abcdef&tbUsername=admin&tbPassword=secret";

        var display = FormFields.FormatForDisplay(body, "application/x-www-form-urlencoded");

        Assert.Contains("tbUsername = admin", display);
        Assert.Contains("tbPassword = secret", display);
        Assert.Contains("Hidden: __VIEWSTATE (6 chars)", display);
        Assert.DoesNotContain("__VIEWSTATE = abcdef", display);
    }

    [Fact]
    public void ParsesJsonBodies()
    {
        var fields = FormFields.Parse("{\"user\":\"admin\",\"password\":\"secret\"}", "application/json");

        Assert.Equal(2, fields.Count);
        Assert.Equal("admin", fields.Single(field => field.Name == "user").Value);
        Assert.Equal("secret", fields.Single(field => field.Name == "password").Value);
        Assert.Contains("user=admin", FormFields.Summarize(
            "{\"user\":\"admin\",\"password\":\"secret\"}",
            "application/json"));
    }

    [Fact]
    public void DetectsFormBodyWithoutContentType()
    {
        var fields = FormFields.Parse("username=admin&password=secret", null);

        Assert.Equal(2, fields.Count);
        Assert.Contains("password=secret", FormFields.Summarize("username=admin&password=secret", null));
    }

    [Fact]
    public void IgnoresPlainTextBodies()
    {
        Assert.Empty(FormFields.Parse("hello world", "text/plain"));
        Assert.Equal(string.Empty, FormFields.Summarize("hello world", "text/plain"));
    }
}
