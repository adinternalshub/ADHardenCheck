using System;
using System.IO;
using ADHardenCheck;

static partial class Tests
{
    static BaselineItem Item(Baseline b, string end) { foreach (BaselineItem i in b.Items) if (i.Name.EndsWith(end)) return i; return null; }

    static void BaselineTests(string raw)
    {
        Baseline b = Baseline.Capture(Parse(raw));
        Check(b.Items.Count == 35 && b.Pass == 35 && b.Total == 237, "baseline holds exactly the 35 passing checks");
        int notSet = 0, ticked = 0; foreach (BaselineItem i in b.Items) { if (i.Carrier == Carrier.Nothing) { notSet++; if (i.Include) ticked++; } }
        Check(notSet == 4 && ticked == 0, "the 4 checks that pass while not set are never enforced");
        BaselineItem x = Item(b, "ShutdownWithoutLogon");
        Check(x.Type == "REG_DWORD" && x.Value == "0" && x.Carrier == Carrier.RegistryPolicy && x.Include, "registry policy value with type");
        x = Item(b, @"LanmanServer\Parameters\RequireSecuritySignature"); Check(x.Value == "1" && x.Carrier == Carrier.RegistryTattoo, "value outside the policy keys is marked as staying");
        x = Item(b, "Enforce password history"); Check(x.Value == "24" && x.Carrier == Carrier.DomainRoot, "password policy needs a domain-root GPO");
        foreach (BaselineItem i in b.Items) if (i.Category == "WindowsFirewall") Check(i.Carrier == Carrier.NeedsTest && !i.Include, "firewall value is not ticked: " + i.Name);
        x = null; foreach (BaselineItem i in b.Items) if (i.Kind == CheckKind.UserRight) x = i;
        Check(x != null && x.Value.StartsWith("S-1-5-"), "user right holds the SIDs only: " + (x == null ? "none" : x.Value));

        // Hardened multi-line banner: the baseline must keep the line breaks that lists do not show.
        string set = Banner(raw, "WARNING\r\n\r\n<Authorised> & \"audited\"");
        int u = set.IndexOf("\"audited\"][BitMask: 0xc]"); set = set.Substring(0, u) + "\"audited\"][BitMask: 0x4c]" + set.Substring(u + "\"audited\"][BitMask: 0xc]".Length).Replace("0x10c]", "0x14c]");
        // the three checks between the banner and ShutdownWithoutLogon do not exist, so only the totals change
        set = set.Replace("[ 3 / 16 ]", "[ 4 / 16 ]").Replace("[   3 /  16 ]", "[   4 /  16 ]").Replace("[  35 / 237 ]", "[  36 / 237 ]");
        b = Baseline.Capture(Parse(set)); x = Item(b, "LegalNoticeText");
        Check(x != null && x.Value == "WARNING\r\n\r\n<Authorised> & \"audited\"" && x.Type == "REG_SZ", "line breaks of the banner are kept");

        string f = Path.GetTempFileName();
        try
        {
            x.Include = false; b.Save(f); Baseline c = Baseline.Load(f);
            bool same = c.Items.Count == b.Items.Count && c.Server == b.Server && c.Pass == 36;
            for (int i = 0; same && i < c.Items.Count; i++) same = c.Items[i].Value == b.Items[i].Value && c.Items[i].Include == b.Items[i].Include && c.Items[i].Carrier == b.Items[i].Carrier && c.Items[i].Type == b.Items[i].Type;
            Check(same, "save and load gives the same baseline, line breaks and ticks included");
            File.WriteAllText(f, "<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///c:/windows/win.ini\">]><hcbaseline version=\"1\">&x;</hcbaseline>");
            bool refused = false; try { Baseline.Load(f); } catch { refused = true; } Check(refused, "a baseline with a DTD is refused");
        }
        finally { File.Delete(f); }

        bool no = false; try { Baseline.Capture(Parse(raw.Replace("[  35 / 237 ]", "[  36 / 237 ]"))); } catch (InvalidOperationException) { no = true; }
        Check(no, "an unverified run cannot become a baseline");
        Check(Baseline.CarrierOf(CheckKind.Registry, @"SOFTWARE\Policies\Microsoft\X\Y") == Carrier.RegistryPolicy, "policy key");
    }
}
