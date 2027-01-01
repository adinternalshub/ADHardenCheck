using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Text;
using ADHardenCheck;

static partial class Tests
{
    const string Ou = "OU=Domain Controllers,DC=lab,DC=test", Root = "DC=lab,DC=test", Gp1 = "{11111111-1111-1111-1111-111111111111}", Gp2 = "{22222222-2222-2222-2222-222222222222}", Gp3 = "{33333333-3333-3333-3333-333333333333}";
    const string Apply = "edacfd8f-ffb3-11d1-b41d-00a0c968f939";
    static GpoState Sd(string sddl) { GpoState g = new GpoState(); GpoFilter.Read(new RawSecurityDescriptor(sddl), g); return g; }
    static string Fails(Action a) { try { a(); return ""; } catch (InvalidOperationException ex) { return ex.Message; } }
    static bool Any(List<string> l, string part) { return l.Exists(delegate(string x) { return x.IndexOf(part, StringComparison.OrdinalIgnoreCase) >= 0; }); }
    static string Line(DcCheck c, Mark m, string part) { foreach (CheckLine l in c.Lines) if (l.State == m && l.Text.IndexOf(part, StringComparison.OrdinalIgnoreCase) >= 0) return l.Text; return ""; }
    static CreatedGpo Made(string id, string area) { CreatedGpo c = new CreatedGpo(); c.Id = id; c.Name = "SEC-" + area; c.Area = area; c.Domain = "lab.test"; return c; }
    static List<CreatedGpo> Two { get { return new List<CreatedGpo> { Made(Gp1, "LDAP"), Made(Gp2, "UserRights") }; } }

    static void RolloutTests()
    {
        // ---- who may apply a GPO. This is the access list that AD gives to a new GPO.
        string std = "O:SYG:SYD:P(A;CI;RPWPCCDCLCLORCWOWDSDDTSW;;;S-1-5-21-1-2-3-512)(A;CI;RPWPCCDCLCLORCWOWDSDDTSW;;;SY)(A;CI;RPLCLORC;;;AU)(OA;CI;CR;" + Apply + ";;AU)(A;CIIO;RPWPCCDCLCLORCWOWDSDDTSW;;;CO)(A;CI;RPLCLORC;;;ED)";
        GpoState g = Sd(std); Check(g.Apply.Count == 1 && g.Apply[0] == GpoFilter.Everyone && g.AllRead && !g.Deny, "the filter of a new GPO is Authenticated Users: " + string.Join(",", g.Apply.ToArray()));
        g = Sd("O:SYG:SYD:(A;CI;RPLCLORC;;;AU)(A;CI;RPLCLORC;;;S-1-5-21-1-2-3-1001)(OA;CI;CR;" + Apply + ";;S-1-5-21-1-2-3-1001)"); Check(g.Apply.Count == 1 && g.Apply[0].EndsWith("-1001") && g.AllRead, "one DC may apply it, everyone may read it");
        Check(Sd("O:SYG:SYD:(A;CI;RPLCLORC;;;ED)(OA;CI;CR;" + Apply + ";;S-1-5-21-1-2-3-1001)").AllRead == false, "a missing Read for Authenticated Users is seen");
        Check(Sd("O:SYG:SYD:(A;CI;CR;;;WD)").Apply.Contains("S-1-1-0") && Sd("O:SYG:SYD:(A;CI;GA;;;WD)").Apply.Contains("S-1-1-0"), "a right to everything includes the right to apply");
        Check(Sd("O:SYG:SYD:(OA;CI;CR;11111111-ffb3-11d1-b41d-00a0c968f939;;WD)").Apply.Count == 0 && Sd("O:SYG:SYD:(OA;CIIO;CR;" + Apply + ";;WD)").Apply.Count == 0, "another extended right, or one for child objects only, does not count");
        Check(Sd("O:SYG:SYD:(OD;CI;CR;" + Apply + ";;S-1-5-21-1-2-3-1001)(OA;CI;CR;" + Apply + ";;AU)").Deny, "a deny entry is seen");

        // ---- start: filter first, then the link
        FakeDomain h = new FakeDomain(); List<DcFacts> facts = new List<DcFacts>(); RolloutPrep p = Rollouts.PrepareStart(h, "lab.test", Two, "dc2.lab.test", 0, facts, null);
        Check(p.Stops.Count == 0 && h.Ops.Count == 0 && p.Dcs.Count == 1 && p.Dcs[0].Before.Count == 2, "the preparation only reads, and saves the old values: " + string.Join(" | ", p.Stops.ToArray()));
        Check(p.Dcs[0].Before["reg:" + RegPath.Signing.ToLowerInvariant()] == "dword:1" && p.Changes(p.Dcs[0]) == 2 && Any(p.Warnings, "no impact check"), "old values, number of changes, and a warning without an impact check");
        Rollouts.Start(h, p, null); RolloutRecord r = p.Record; int f1 = h.Ops.IndexOf("filter " + Gp2 + " dc2"), l1 = h.Ops.IndexOf("link " + Gp1);
        Check(r.Status == RolloutRecord.Running && r.Phase == "Pilot" && f1 >= 0 && l1 > f1, "every filter is set before the first link: " + string.Join(", ", h.Ops.ToArray()));
        Check(h.Ops[0] == "save Interrupted" && h.Ops[h.Ops.Count - 1] == "save Running", "the record is on disk before the first change"); Check(!h.Exposed, "at no moment could another DC apply a linked GPO");
        Check(h.G[Gp1].Apply.Count == 1 && h.G[Gp1].Apply[0] == h.SidOf("dc2") && h.G[Gp1].Links[0] == Ou, "the GPO is linked at the OU for the pilot only");

        // ---- check
        h.Refreshed.Add("dc2"); Rollouts.Check(h, r, null); RolloutMember m = r.Dcs[0]; Check(m.Last.Passed && m.GoodSince.HasValue && Line(m.Last, Mark.Ok, "All 2 values").Length > 0, "the pilot passes: " + Bad(m.Last));
        Check(r.Outside.Count == 2 && r.Outside.TrueForAll(delegate(CheckLine x) { return x.State == Mark.Ok; }) && RolloutRules.Gate(r, DateTime.Now).Count == 0, "the other DCs did not change, and the rollout may go on: " + string.Join("|", RolloutRules.Gate(r, DateTime.Now).ToArray()));
        r.WatchHours = 24; Check(Any(RolloutRules.Gate(r, DateTime.Now), "watch time"), "the watch time blocks the next step"); m.GoodSince = DateTime.Now.AddHours(-25); Check(RolloutRules.Gate(r, DateTime.Now).Count == 0, "a clean check after the watch time opens it"); Check(Any(RolloutRules.Gate(r, DateTime.Now.AddHours(30)), "older than a day"), "an old check does not open it"); r.WatchHours = 0;
        h.Leak = "dc1"; Rollouts.Check(h, r, null); Check(Any(RolloutRules.Gate(r, DateTime.Now), "not part of the rollout"), "a GPO on a DC outside the rollout stops it"); h.Leak = "";
        Rollouts.Check(h, r, null); h.G[Gp1].Version = h.G[Gp1].FileVersion = 2; p = Rollouts.PrepareMore(h, r, new List<string> { "dc1.lab.test" }, facts, null); Check(Any(p.Stops, "content has changed"), "a GPO that was edited after the pilot is not rolled out further");
        h.G[Gp1].Version = h.G[Gp1].FileVersion = 1; h.G[Gp1].Apply.Add("S-1-5-21-1-2-3-9999"); p = Rollouts.PrepareMore(h, r, new List<string> { "dc1.lab.test" }, facts, null); Check(Any(p.Stops, "security filter is not"), "a filter that was changed by hand is found"); h.G[Gp1].Apply.Remove("S-1-5-21-1-2-3-9999");
        string signing = h.G[Gp1].Settings[0].Canon; h.G[Gp1].Settings[0].Canon = "dword:1"; Check(Any(RolloutRules.Drift(r, h.Read(new List<string> { Gp1, Gp2 })), "content has changed"), "a changed value with the same version is found"); h.G[Gp1].Settings[0].Canon = signing;
        Check(Fails(delegate { Rollouts.More(h, p, null); }).Length > 0, "a step with an open objection cannot run");

        // ---- a group, then all
        h.Ops.Clear(); p = Rollouts.PrepareMore(h, r, new List<string> { "dc1.lab.test" }, facts, null); Check(p.Stops.Count == 0 && !p.Everyone && p.Dcs[0].Before.Count == 2, "next DC: old values are saved first: " + string.Join("|", p.Stops.ToArray())); Rollouts.More(h, p, null);
        Check(r.Phase == "2 DCs" && h.G[Gp1].Apply.Count == 2 && !h.Exposed && r.OutsideTime == null, "two DCs may apply it now"); Check(Any(RolloutRules.Gate(r, DateTime.Now), "dc1.lab.test: not checked"), "the new DC must pass its own check first");
        h.Refreshed.Add("dc1"); Rollouts.Check(h, r, null); p = Rollouts.PrepareAccounts(h, r, Made(Gp3, "Accounts"), null); Check(Any(p.Stops, "comes last"), "the password GPO waits until all DCs are done");
        p = Rollouts.PrepareMore(h, r, new List<string> { "dc3.lab.test" }, facts, null); Check(p.Everyone, "the last DC completes the rollout"); h.AllExpected = true; Rollouts.More(h, p, null); Check(r.Everyone && r.Phase == "All DCs" && h.G[Gp1].Apply.Count == 1 && h.G[Gp1].Apply[0] == GpoFilter.Everyone, "then the standard filter is back, so future DCs get the GPOs too");

        // ---- password GPO
        h.Refreshed.Add("dc3"); Rollouts.Check(h, r, null); Check(r.Dcs.TrueForAll(delegate(RolloutMember x) { return x.Last.Passed; }), "all DCs pass"); h.Blocked = true; Check(Any(Rollouts.PrepareAccounts(h, r, Made(Gp3, "Accounts"), null).Stops, "blocks inheritance"), "blocked inheritance stops the password GPO"); h.Blocked = false;
        p = Rollouts.PrepareAccounts(h, r, Made(Gp3, "Accounts"), null); Check(p.Stops.Count == 0, "password GPO can go: " + string.Join("|", p.Stops.ToArray())); h.Fail = "link"; string msg = Fails(delegate { Rollouts.LinkAccounts(h, p, null); }); Check(msg.Contains("is not linked") && r.Gpos.Count == 2 && r.Status == RolloutRecord.Running && h.G[Gp3].Apply[0] == GpoFilter.Everyone, "a failed password step leaves the rest as it was: " + msg); h.Fail = "";
        p = Rollouts.PrepareAccounts(h, r, Made(Gp3, "Accounts"), null); Rollouts.LinkAccounts(h, p, null); Check(h.G[Gp3].Links[0] == Root && h.G[Gp3].Apply[0] == "S-1-5-21-1-2-3-516" && r.Dcs[0].Before["account:minimumpasswordlength"] == "7" && r.Dcs[0].Last == null, "password GPO: domain root, domain controllers only, old values saved, new check needed");

        // ---- stop
        h.Ops.Clear(); List<string> left = Rollouts.Stop(h, r, null); Check(left.Count == 0 && r.Status == RolloutRecord.Stopped && !r.Active && h.G[Gp1].Links.Count == 0 && h.G[Gp3].Links.Count == 0 && h.G[Gp3].Apply[0] == GpoFilter.Everyone && !h.Exposed, "stop removes the links and restores the filter"); Check(r.Dcs[0].Before.Count == 3, "the saved old values stay in the record");

        // ---- refused starts
        h = new FakeDomain(); List<CreatedGpo> acc = Two; acc.Add(Made(Gp3, "Accounts")); Check(Any(Rollouts.PrepareStart(h, "lab.test", acc, "dc2.lab.test", 0, facts, null).Stops, "whole domain"), "a password GPO is refused for a pilot");
        Func<Action<FakeDomain>, List<string>> start = delegate(Action<FakeDomain> change) { FakeDomain x = new FakeDomain(); change(x); return Rollouts.PrepareStart(x, "lab.test", Two, "dc2.lab.test", 0, facts, null).Stops; };
        Check(Any(start(delegate(FakeDomain x) { x.G[Gp1].Links.Add(Root); }), "already linked"), "a linked GPO is refused"); Check(Any(start(delegate(FakeDomain x) { x.G[Gp1].Wmi = true; }), "WMI"), "a WMI filter is refused"); Check(Any(start(delegate(FakeDomain x) { x.G[Gp1].FileVersion = 2; }), "differ"), "different versions in AD and SYSVOL are refused");
        Check(Any(start(delegate(FakeDomain x) { x.G[Gp1].Apply[0] = "S-1-1-0"; }), "changed by hand"), "another filter is refused"); Check(Any(start(delegate(FakeDomain x) { x.G.Remove(Gp1); }), "not found"), "a missing GPO is refused"); Check(Any(start(delegate(FakeDomain x) { x.OutOfOu = "dc2"; }), "not in the Domain Controllers OU"), "a DC outside the OU is refused");
        Check(Any(start(delegate(FakeDomain x) { x.Unread = true; }), "current value of"), "without the old values nothing starts"); Check(Any(start(delegate(FakeDomain x) { x.Sick = "SYSVOL share"; }), "not healthy"), "a DC that is not healthy is refused"); Check(start(delegate(FakeDomain x) { x.Sick = "Replication"; }).Count == 0, "an old replication failure is a warning");
        DcFacts block = Dc(20348); block.Host = "dc2.lab.test"; Ev(block, "ds", 2889, "10.0.0.9:1", "LAB\\app", "0"); facts.Add(block); Check(Any(start(delegate(FakeDomain x) { }), "LDAP signing"), "a client that would fail stops the start");
        // The same check, made with "This server" or a short name on the Targets page.
        Target me = new Target(); me.Host = block.Host = "DC2"; block.Source = me; Check(!block.Is("dc2.lab.test"), "a short name alone does not say which DC it is"); me.IsDc = true; me.Domain = "lab.test"; Check(block.Is("dc2.lab.test") && !block.Is("dc2.other.test") && Any(start(delegate(FakeDomain x) { }), "LDAP signing"), "a check under the short name also stops the start"); me.Dns = "dc2.disjoint.test"; Check(block.Is("dc2.disjoint.test") && !block.Is("dc2.lab.test"), "the name that AD gives counts first"); facts.Clear();
        // The domain list of the GPO and rollout pages.
        List<Target> ts = new List<Target>(); Check(Discovery.DomainsOf(ts, "lab.test").Count == 1 && Discovery.DomainsOf(ts, "").Count == 0, "the domain of this computer is offered without a search"); ts.Add(me); Target ot = new Target(); ot.Domain = "Other.test"; ot.IsDc = true; ts.Insert(0, ot); Target mem = new Target(); mem.Domain = "member.test"; ts.Add(mem); List<string> dl = Discovery.DomainsOf(ts, "LAB.test"); Check(dl.Count == 2 && dl[0] == "Other.test" && dl[1] == "lab.test", "each domain once, listed DCs first, no member servers: " + string.Join(",", dl.ToArray()));
        Check(Discovery.Describe("localhost", new Account()) == null, "a server without AD is not taken for a DC"); string own = Discovery.MyDomain(); Check(own != null, "own domain: '" + own + "'");

        // ---- client events that the start reads itself: newer than the impact check, or there was none
        Action<DcFacts> cbt = delegate(DcFacts x) { x.Build = 29716; x.Reg[RegPath.LdapDiag] = "2"; Ev(x, "ds", 3074, "10.0.0.7:50123", "LAB\\legacy"); x.Logs["ds"].Events[0].Time = Now; };
        Func<List<DcFacts>, Action<DcFacts>, RolloutPrep> fresh = delegate(List<DcFacts> known, Action<DcFacts> seen) { FakeDomain x = new FakeDomain(); x.G[Gp1].Settings[0] = Mk(CheckKind.Registry, RegPath.Cbt, "REG_DWORD", "2"); x.Seen = seen; RolloutPrep q = Rollouts.PrepareStart(x, "lab.test", Two, "dc2.lab.test", 0, known, null); Check(x.Ops.Count == 0, "the preparation only reads"); return q; };
        List<DcFacts> none = new List<DcFacts>(); p = fresh(none, cbt); string stops = string.Join(" | ", p.Stops.ToArray());
        Check(p.Stops.Count == 1 && stops.Contains("LDAP channel binding") && stops.Contains("10.0.0.7") && stops.Contains("LAB\\legacy"), "a client that the start itself sees stops it, by name: " + stops); Check(p.Dcs[0].ScoreBefore == null, "a stopped start does not run the evaluation");
        DcFacts clean = Dc(29716); clean.Host = "dc2.lab.test"; clean.Reg[RegPath.LdapDiag] = "2"; clean.AuditSince["ldap"] = Now.AddDays(-20); Check(Area(clean, "ldap-cbt").Verdict == Verdict.Ready && Any(fresh(new List<DcFacts> { clean }, cbt).Stops, "10.0.0.7"), "a client that came after a clean impact check also stops it");
        p = fresh(none, delegate(DcFacts x) { Ev(x, "ds", 3040, "4"); }); Check(Any(p.Stops, "4 unprotected bind"), "a daily summary without names also stops it: " + string.Join(" | ", p.Stops.ToArray()));
        p = fresh(none, delegate(DcFacts x) { cbt(x); x.Reg[RegPath.Cbt] = "2"; }); Check(p.Stops.Count == 0 && Any(p.Warnings, "10.0.0.7"), "already enforced: the GPO makes it no worse, so the client is a warning: " + string.Join(" | ", p.Stops.ToArray()));
        p = fresh(none, delegate(DcFacts x) { Ev(x, "ds", 2889, "10.0.0.8:1", "LAB\\app", "0"); }); Check(p.Stops.Count == 0, "a client of a setting that is not in the GPO does not stop it"); p = fresh(none, delegate(DcFacts x) { x.Error = "access denied"; }); Check(p.Stops.Count == 0 && Any(p.Warnings, "access denied"), "client events that cannot be read are a warning");
        p = fresh(none, delegate(DcFacts x) { cbt(x); for (int i = 0; i < 9; i++) Ev(x, "ds", 3074, "10.0.1." + i + ":1", "LAB\\u" + i); }); Check(p.Stops.Count == 1 && p.Stops[0].Contains("10.0.0.7") && p.Stops[0].Contains("and 5 more"), "a long list is shortened, the newest client first: " + string.Join(" | ", p.Stops.ToArray()));
        h = Ready(out r); h.Seen = delegate(DcFacts x) { Ev(x, "ds", 2889, "10.0.0.8:1", "LAB\\app", "0"); }; p = Rollouts.PrepareMore(h, r, new List<string> { "dc1.lab.test" }, none, null); Check(Any(p.Stops, "10.0.0.8") && Any(p.Stops, "dc1.lab.test"), "the next DCs are checked the same way: " + string.Join(" | ", p.Stops.ToArray()));

        // ---- failures while writing
        foreach (string mode in new string[] { "filter", "link", "link2", "silent" })
        {
            h = new FakeDomain(); p = Rollouts.PrepareStart(h, "lab.test", Two, "dc2.lab.test", 0, facts, null); h.Fail = mode; msg = Fails(delegate { Rollouts.Start(h, p, null); });
            Check(msg.Contains("No GPO of it is linked") && h.G[Gp1].Links.Count == 0 && h.G[Gp2].Links.Count == 0 && h.G[Gp1].Apply[0] == GpoFilter.Everyone && h.G[Gp2].Apply[0] == GpoFilter.Everyone && p.Record.Status == RolloutRecord.Stopped && !h.Exposed, "a failure at '" + mode + "' is taken back: " + msg);
        }
        h = new FakeDomain(); p = Rollouts.PrepareStart(h, "lab.test", Two, "dc2.lab.test", 0, facts, null); h.Fail = "link2"; h.NoUnlink = true; msg = Fails(delegate { Rollouts.Start(h, p, null); }); Check(msg.Contains(Gp1) && p.Record.Status == RolloutRecord.Broken && p.Record.Active && h.G[Gp1].Apply[0] == h.SidOf("dc2") && !h.Exposed, "a link that stays keeps its narrow filter, and is named: " + msg);
        h.NoUnlink = false; h.Fail = ""; Check(Rollouts.Stop(h, p.Record, null).Count == 0 && p.Record.Status == RolloutRecord.Stopped, "stop works later, also from that state");
        h = new FakeDomain(); p = Rollouts.PrepareStart(h, "lab.test", Two, "dc2.lab.test", 0, facts, null); h.Fail = "save"; Check(Fails(delegate { Rollouts.Start(h, p, null); }).Length > 0 && h.Ops.Count == 0, "no change without a saved record");
        h = new FakeDomain(); p = Rollouts.PrepareStart(h, "lab.test", Two, "dc2.lab.test", 0, facts, null); h.G[Gp1].Version = h.G[Gp1].FileVersion = 5; Check(Fails(delegate { Rollouts.Start(h, p, null); }).Contains("changed in the meantime") && h.G[Gp1].Links.Count == 0, "a GPO that changes while the confirmation is open is not linked");
        h = Ready(out r); p = Rollouts.PrepareMore(h, r, new List<string> { "dc1.lab.test" }, facts, null); h.Fail = "filter2"; msg = Fails(delegate { Rollouts.More(h, p, null); }); Check(msg.Contains("taken out again") && r.Dcs.Count == 1 && r.Status == RolloutRecord.Running && h.G[Gp1].Apply.Count == 1 && h.G[Gp1].Links.Count == 1, "a failed extension goes back to the pilot: " + msg);
        h = Ready(out r); h.G[Gp1].Links.Add(Root); left = Rollouts.Stop(h, r, null); Check(left.Count == 1 && h.G[Gp1].Links.Count == 1 && h.G[Gp1].Apply[0] == h.SidOf("dc2") && !h.Exposed, "a link that someone else added is left alone, with the narrow filter: " + string.Join("", left.ToArray()));
        h = Ready(out r); h.G.Remove(Gp1); Check(Rollouts.Stop(h, r, null).Count == 0, "a GPO that was deleted does not block the stop");

        // ---- one check in detail
        h = Ready(out r); m = r.Dcs[0]; List<GpoSetting> want = r.Settings(); Func<Action<DcNow>, DcCheck> judge = delegate(Action<DcNow> change) { DcNow n = h.Look("dc2.lab.test", want, DateTime.Now, m.Since); change(n); return RolloutRules.Judge(r, m, n); };
        Check(judge(delegate(DcNow n) { }).Passed, "nothing wrong"); DcCheck c = judge(delegate(DcNow n) { n.Applied.Clear(); n.Values["reg:" + RegPath.Signing.ToLowerInvariant()] = "dword:1"; }); Check(c.Result == Mark.Wait && !c.Passed, "just linked and not applied yet: waiting, not a problem: " + Bad(c));
        DateTime since = m.Since; m.Since = DateTime.Now.AddHours(-3); c = judge(delegate(DcNow n) { n.Applied.Clear(); }); Check(c.Result == Mark.Bad, "after an hour it is a problem"); m.Since = since;
        c = judge(delegate(DcNow n) { n.Values["reg:" + RegPath.Signing.ToLowerInvariant()] = "dword:1"; }); Check(Line(c, Mark.Bad, "another GPO").Length > 0, "applied, but another value is in effect"); Check(judge(delegate(DcNow n) { n.Values.Clear(); }).Result == Mark.Bad && judge(delegate(DcNow n) { n.AppliedWhy = "denied"; }).Result == Mark.Bad && judge(delegate(DcNow n) { n.ErrorsWhy = "denied"; }).Result == Mark.Bad && judge(delegate(DcNow n) { n.Error = "off"; }).Result == Mark.Bad, "what cannot be read is never OK");
        Check(judge(delegate(DcNow n) { n.Applied[Gp1].Used = false; }).Result == Mark.Wait && judge(delegate(DcNow n) { n.Applied[Gp1].File = 0; }).Result == Mark.Wait, "a filtered GPO or an older version is not applied");
        Check(judge(delegate(DcNow n) { n.Health[0].Good = false; }).Result == Mark.Bad && judge(delegate(DcNow n) { n.Health.RemoveAt(0); }).Result == Mark.Bad, "a service that stopped or disappeared is a problem"); m.Health[0].Good = false; Check(judge(delegate(DcNow n) { n.Health[0].Good = false; }).Result == Mark.Note, "a fault from before the rollout is a note"); m.Health[0].Good = true;
        Func<string, ErrorEvent> err = delegate(string s) { ErrorEvent e = new ErrorEvent(); e.Source = s; e.Id = 1058; e.Count = 1; e.Last = DateTime.Now; return e; };
        Check(judge(delegate(DcNow n) { n.Errors.Add(err("Security policy")); }).Result == Mark.Bad, "a new security policy error is a problem"); Check(judge(delegate(DcNow n) { n.Errors.Add(err("Group Policy")); n.PolicyStart = DateTime.Now.AddSeconds(5); }).Result == Mark.Note, "a Group Policy error that a later refresh solved is a note"); m.Errors.Add(err("Security policy")); Check(judge(delegate(DcNow n) { n.Errors.Add(err("Security policy")); }).Result == Mark.Note, "an error that was there before is a note"); m.Errors.Clear();
        c = judge(delegate(DcNow n) { RawEvent(n, 2889, "10.0.0.7:5", "LAB\\old", "0"); }); Check(c.Result == Mark.Bad && c.Clients.Count == 1 && c.Clients[0].Client == "10.0.0.7" && c.EventsRead, "an affected client is a problem and is named"); Check(judge(delegate(DcNow n) { RawEvent(n, 2888, "3", "0"); }).Result == Mark.Bad, "refused binds count also without client names");
        RolloutRules.Take(m, c); Check(m.GoodSince == null && m.EventsFrom == c.Time, "a problem restarts the watch time"); m.Since = m.Since.AddHours(-1); c = judge(delegate(DcNow n) { RawEvent(n, 2889, "10.0.0.7:5", "LAB\\old", "0"); n.Facts.Log("ds").Events[0].Time = m.EventsFrom.AddSeconds(-1); }); Check(c.Result == Mark.Note && c.Clients.Count == 1, "after the repair the old event stays visible, but does not block: " + Bad(c)); RolloutRules.Take(m, c); Check(m.GoodSince == c.Time, "the watch time starts again");
        DateTime keep = m.EventsFrom; c = judge(delegate(DcNow n) { n.Facts.Log("ds").Error = "denied"; }); RolloutRules.Take(m, c); Check(c.Result == Mark.Bad && m.EventsFrom == keep, "an unread log does not move the start of the events");
        Check(RolloutRules.Outsider(r, new DcNow { Host = "x", Error = "off" }).State == Mark.Note, "a DC outside that cannot be read is a note");

        // ---- refresh
        int waits = 0; h = Ready(out r); h.Lag = 2; Check(Rollouts.Push(h, r, r.Dcs, 5, delegate { waits++; }, null).Count == 0 && waits == 2 && h.Ops.Contains("refresh dc2"), "the refresh waits for replication"); h.Ops.Clear(); h.Lag = 99; Check(Rollouts.Push(h, r, r.Dcs, 3, delegate { }, null).Count == 1 && !h.Ops.Contains("refresh dc2"), "without replication there is no refresh, and a note");

        // ---- report and confirmation
        h = new FakeDomain(); h.G[Gp1].Name = "SEC <script>x</script>"; List<CreatedGpo> odd = Two; odd[0].Name = h.G[Gp1].Name; p = Rollouts.PrepareStart(h, "lab.test", odd, "dc2.lab.test", 0, facts, null); string ask = RolloutReport.Confirm(p, true); Check(ask.Contains("Only dc2.lab.test") && ask.Contains("2 of 2 value(s) change") && ask.Contains(RolloutReport.NoRestore) && ask.Contains("no impact check"), "the confirmation names the DC, the number of changes, the warning and what is not restored");
        Rollouts.Start(h, p, null); string page = RolloutReport.Html(p.Record, new List<string> { "a<b" }); Check(!page.Contains("<script>x") && page.Contains("SEC &lt;script&gt;") && page.Contains("Not checked"), "the report escapes names, also before the first check");

        // ---- record
        string dir = Path.Combine(Path.GetTempPath(), "hc_roll_" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        try
        {
            RolloutStore.FileName = Path.Combine(dir, "r.xml"); RolloutStore.Reload(); h = Ready(out r); m = r.Dcs[0]; m.Before["reg:x"] = "sz:a\0b\uD83D \uD83D\uDE00 <&>\r\n c "; m.Before["right:y"] = ""; Offender o = new Offender(); o.Client = "<b>\u0001"; o.Detail = "d"; o.Count = 2; m.Last.Clients.Add(o); RolloutStore.Put(r); RolloutStore.Put(r); DateTime good = m.GoodSince.Value;
            RolloutStore.Reload(); RolloutRecord b = RolloutStore.For("LAB.test"); RolloutMember x = b.Dcs[0]; Check(b != r && b.Id == r.Id && b.Gpos.Count == 2 && b.Gpos[1].Settings[0].Canon == r.Gpos[1].Settings[0].Canon && b.Gpos[0].Linked && b.Status == r.Status && b.Log.Count == r.Log.Count, "the record survives a restart");
            Check(x.Before["reg:x"] == m.Before["reg:x"] && x.Before["right:y"] == "" && x.GoodSince == good && x.Since == m.Since && x.Health.Count == m.Health.Count && x.Last.Lines.Count == m.Last.Lines.Count && x.Last.Clients[0].Client == "<b>?", "old values come back exactly, also with characters that XML does not allow");
            Check(RolloutRules.Drift(b, h.Read(new List<string> { Gp1, Gp2 })).Count == 0 && RolloutRules.Gate(b, DateTime.Now).Count == 0, "a loaded record can go on");
            File.WriteAllText(RolloutStore.FileName, "<hcrollouts><rollout"); RolloutStore.Reload(); Check(RolloutStore.Problem.Length > 0 && Fails(delegate { RolloutStore.Put(r); }).Length > 0 && File.ReadAllText(RolloutStore.FileName) == "<hcrollouts><rollout", "a damaged record is never written over");
        }
        finally { RolloutStore.FileName = Path.Combine(dir, "none.xml"); RolloutStore.Reload(); Directory.Delete(dir, true); }

        // ---- reading
        Func<string, long?, string> acc1 = delegate(string id, long? v) { return DcReader.Account_("account:" + id, delegate(string a) { return v; }); };
        Check(acc1("lockoutduration", -18000000000L) == "30" && acc1("lockoutduration", long.MinValue) == "-1" && acc1("lockoutduration", 0) == "0" && acc1("passwordcomplexity", 9) == "1" && acc1("allowadministratorlockout", 9) == "1" && acc1("allowadministratorlockout", 1) == "0" && acc1("minimumpasswordlength", null) == null && acc1("other", 1) == null, "domain values as the policy writes them");
        Dictionary<string, string> aud = DcReader.ParseAudit("Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\nDC1,System,Anmelden,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg und Fehler,,3\nDC1,,Option:CrashOnAuditFail,,Disabled,,0"); Check(aud.Count == 1 && aud["audit:{0cce9215-69ae-11d9-bed3-505054503030}"] == "3", "the audit policy is read by number, in any language");
        Check(Fails(delegate { DcReader.ParseAudit("Error 0x00000522 occurred:\nA required privilege is not held by the client."); }).Contains("0x00000522"), "an auditpol error is not an empty policy");
        DcNow here = new DcNow(); DcReader.Applied(null, here); Check(here.Applied.ContainsKey("Local Group Policy") && here.Applied["Local Group Policy"].Used && here.PolicyStart > DateTime.Now.AddDays(-400) && here.PolicyStart <= DateTime.Now, "the real list of applied GPOs of this PC can be read: " + here.Applied.Count + ", " + here.PolicyStart);
        RegValue rv = new RegValue(); rv.Exists = true; rv.Type = "DWord"; rv.Data = "-1"; Check(DcReader.Canon(rv) == "dword:4294967295" && DcReader.Canon(new RegValue()) == DcNow.NotSet, "registry values compare with the GPO");
        string[] cmd = DcReader.Command("localhost", "(echo a b& type \"%SystemRoot%\\win.ini\" & echo end)"); Check(cmd[0] == "a b" && cmd[cmd.Length - 1].Trim() == "end" && cmd.Length > 3, "a grouped command with quotes runs: " + cmd.Length + " lines");
    }
    static string Bad(DcCheck c) { StringBuilder b = new StringBuilder(); foreach (CheckLine l in c.Lines) if (l.State > Mark.Note) b.Append(l.State + " " + l.Text + " | "); return b.ToString(); }
    static void RawEvent(DcNow n, int id, params string[] v) { RawEvent e = new RawEvent(); e.Id = id; e.Time = DateTime.Now; e.Values.AddRange(v); n.Facts.Log("ds").Events.Add(e); }
    static FakeDomain Ready(out RolloutRecord r) { FakeDomain h = new FakeDomain(); RolloutPrep p = Rollouts.PrepareStart(h, "lab.test", Two, "dc2.lab.test", 0, new List<DcFacts>(), null); Rollouts.Start(h, p, null); h.Refreshed.Add("dc2"); Rollouts.Check(h, p.Record, null); r = p.Record; return h; }

    // A domain with three DCs. It behaves like AD: a DC applies what is linked and what the filter lets in.
    sealed class FakeDomain : IRolloutHost
    {
        public readonly Dictionary<string, GpoState> G = new Dictionary<string, GpoState>(StringComparer.OrdinalIgnoreCase); public readonly List<string> Ops = new List<string>(), Refreshed = new List<string>(); int writes; public int Lag;
        public string Fail = "", Leak = "", OutOfOu = "", Sick = ""; public bool NoUnlink, Blocked, Unread, Exposed, AllExpected, Sticky, ScoreFails, RestoreFails; public int Linger; public Action<DcFacts> Seen; public readonly Dictionary<string, string> Local = new Dictionary<string, string>(); readonly string[] names = { "dc1", "dc2", "dc3" };
        public FakeDomain()
        {
            Add(Gp1, "SEC-LDAP", Mk(CheckKind.Registry, RegPath.Signing, "REG_DWORD", "2")); Add(Gp2, "SEC-UserRights", Mk(CheckKind.UserRight, "SeBackupPrivilege", "", "S-1-5-32-544")); Add(Gp3, "SEC-Accounts", Mk(CheckKind.Sam, "Minimum password length", "", "14"));
        }
        void Add(string id, string name, GpoSetting s) { GpoState g = new GpoState(); g.Id = id; g.Name = name; g.Exists = g.AllRead = true; g.Version = g.FileVersion = 1; g.Apply.Add(GpoFilter.Everyone); g.Settings.Add(s); G[id] = g; }
        public string SidOf(string dc) { return "S-1-5-21-1-2-3-100" + dc.Substring(2, 1); }
        void Look() { if (!AllExpected) foreach (GpoState g in G.Values) if (g.Links.Contains(Ou) && g.Apply.Contains(GpoFilter.Everyone)) Exposed = true; }
        public GpoState Gpo(string id) { GpoState o; if (!G.TryGetValue(id, out o)) return new GpoState(); GpoState g = new GpoState(); g.Id = id; g.Name = o.Name; g.Exists = true; g.Version = o.Version; g.FileVersion = o.FileVersion; g.AllRead = o.AllRead; g.Wmi = o.Wmi; g.Apply.AddRange(o.Apply); g.Links.AddRange(o.Links); foreach (GpoSetting x in o.Settings) { GpoSetting y = new GpoSetting(); y.Id = x.Id; y.Title = x.Title; y.Canon = x.Canon; y.Part = x.Part; g.Settings.Add(y); } return g; }
        public RolloutState Read(List<string> ids)
        {
            RolloutState s = new RolloutState(); s.Domain = "lab.test"; s.Dn = Root; s.Sid = "S-1-5-21-1-2-3"; s.Blocked = Blocked; foreach (string n in names) { RolloutDc d = new RolloutDc(); d.Host = n + ".lab.test"; d.Sid = SidOf(n); d.InOu = n != OutOfOu; d.Pdc = n == "dc1"; s.Dcs.Add(d); } foreach (string id in ids) s.Gpos[id] = Gpo(id); return s;
        }
        public DcNow Look(string host, List<GpoSetting> settings, DateTime from, DateTime? clients)
        {
            string n = host.Substring(0, 3); DcNow d = new DcNow(); d.Host = host; d.Time = DateTime.Now; d.PolicyStart = DateTime.Now; bool up = Refreshed.Contains(n);
            foreach (GpoState g in G.Values) { AppliedGpo a = new AppliedGpo(); a.Id = g.Id; a.Ad = a.File = g.Version; a.Used = (up && g.Links.Count > 0 && (g.Apply.Contains(SidOf(n)) || g.Apply.Contains(GpoFilter.Everyone) || g.Apply.Contains("S-1-5-21-1-2-3-516"))) || n == Leak; if (g.Links.Count > 0 || n == Leak) d.Applied[g.Id] = a; }
            foreach (GpoSetting s in settings) { if (Unread) { d.Unread[s.Id] = "denied"; continue; } bool on = false; foreach (GpoState g in G.Values) if (g.Settings[0].Id == s.Id && d.Applied.ContainsKey(g.Id) && d.Applied[g.Id].Used) { on = true; d.Values[s.Id] = g.Settings[0].Canon; }
                // Sticky: what Windows often does. The value of the GPO stays when the GPO is gone.
                string stay, old = s.Id.StartsWith("reg:") ? "dword:1" : s.Id.StartsWith("account:") ? "7" : "S-1-5-32-551"; if (on && Sticky) Local[n + s.Id] = d.Values[s.Id]; if (!on) d.Values[s.Id] = Local.TryGetValue(n + s.Id, out stay) ? stay : old;
                if (s.Id.StartsWith("reg:")) { RegValue v = new RegValue(); string c = d.Values[s.Id]; if (c != DcNow.NotSet) { v.Exists = true; v.Type = "DWord"; v.Data = c.Substring(6); } d.Raw[s.Id] = v; } }
            foreach (string x in new string[] { "Service NTDS", "SYSVOL share", "Replication" }) { HealthItem i = new HealthItem(); i.Name = x; i.Good = x != Sick; i.Value = i.Good ? "fine" : "fails"; d.Health.Add(i); }
            if (clients.HasValue) { d.Facts = Dc(20348); d.Facts.Host = host; d.Facts.Now = DateTime.Now; foreach (string k in new string[] { "ds", "smbsrv", "smbcli", "ntlm", "krb" }) { EventBatch b = new EventBatch(); d.Facts.Logs[k] = b; } if (Seen != null) Seen(d.Facts); } return d;
        }
        public void SetFilter(string id, List<string> apply)
        {
            writes++; if ((Fail == "filter" && writes == 2) || (Fail == "filter2" && id == Gp2 && apply.Count == 2)) throw new InvalidOperationException("no right to change"); string t = apply[0]; foreach (string n in names) if (t == SidOf(n)) t = n; Ops.Add("filter " + id + " " + t); G[id].Apply = new List<string>(apply); Look();
        }
        public void Link(string id, string place) { if (Fail == "link" || (Fail == "link2" && id == Gp2)) throw new InvalidOperationException("no right to link"); if (Fail == "silent" && id == Gp2) return; Ops.Add("link " + id); G[id].Links.Add(place); Look(); }
        public void Unlink(string id, string place) { if (NoUnlink) throw new InvalidOperationException("no right to unlink"); Ops.Add("unlink " + id); G[id].Links.Remove(place); }
        public string Behind(string host, RolloutRecord r) { return Lag-- > 0 ? "not replicated yet." : ""; }
        public void Refresh(string host) { Ops.Add("refresh " + host.Substring(0, 3)); }
        public ScoreShot Score(string host)
        {
            string n = host.Substring(0, 3); ScoreShot s = new ScoreShot(); s.Time = DateTime.Now; if (ScoreFails) throw new InvalidOperationException("the tool did not answer"); if (n == "dc3") { s.NoTool = true; s.Why = "No tool."; return s; }
            bool on = false; foreach (GpoState g in G.Values) if (Refreshed.Contains(n) && g.Links.Contains(Ou) && (g.Apply.Contains(SidOf(n)) || g.Apply.Contains(GpoFilter.Everyone))) on = true;
            ScoreCat c = new ScoreCat(); c.Name = "LDAP"; c.Total = 10; c.Pass = on ? 8 : 5; for (int i = c.Pass; i < 10; i++) c.Failed.Add("check " + i); s.Cats.Add(c); s.Has = true; s.Pass = c.Pass; s.Total = 10; return s;
        }
        public string Gone(string host, RolloutRecord r) { return Linger-- > 0 ? "its copy of AD still has the link." : ""; }
        public void Restore(string host, List<RestoreItem> items)
        {
            Ops.Add("restore " + host.Substring(0, 3) + " " + items.Count); foreach (RestoreItem i in items) { if (RestoreFails && i.Setting.Id.StartsWith("right:")) { i.Error = "access denied"; continue; } Local[host.Substring(0, 3) + i.Setting.Id] = i.Before; }
        }
        public void Save(RolloutRecord r) { if (Fail == "save") throw new InvalidOperationException("disk full"); Ops.Add("save " + r.Status); }
    }
}
