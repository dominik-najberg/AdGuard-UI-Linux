# Changelog

Notable changes per release. Versions are [semantic](https://semver.org/); the
public surface this promises against is the application's own behaviour and its
packaging, not any Rust API — the three crates are internal and are not
published to crates.io.

There is no `changelog.Debian.gz` in the `.deb`, on purpose: that file is for an
archive upload and this package is not built for one (`docs/building.md` §5).
This file is the one changelog.

---

## 1.15.1 — 31 December 2026

### No false alarm about refused certificates from local servers

Diagnostics could report *Refused certificates* in red, and send you to the Protection page, when nothing was wrong with AdGuard's certificate. AdGuard writes the same line to its log when a server breaks a secure connection as when a browser refuses the certificate, and a development server on your own computer that speaks only plain HTTP can produce many of them. Connections to servers on your own computer are no longer counted. Refusals on every other site still are.

---

## 1.15.0 — 26 November 2026

### Updates for your userscripts

AdGuard CLI never updates a userscript on its own. Measured from its logs, a script changes only when AdGuard CLI checks for updates, which here is the About page's button. The Extensions page now checks each script itself: once a day, and when you press **Check now** above the list, it asks the script's own server for the latest version. A newer one shows beside the version, and **Update to …** comes first in the script's cog menu. Scripts you switched off are checked too, which AdGuard's own check skips.

### Edit a userscript, and keep your edits

**Edit source…** in the cog opens the script in your text editor. AdGuard keeps a script in memory, so after you save, the page has AdGuard read it again, and the change applies on the next page you load. The row then says *Edited*, and **Revert to original** puts back the author's version.

Your edits survive updates. *Update to …* carries them into the new version. If they clash with what the author changed, a window asks whether to keep your version, use the update, or open both in your editor. An enabled script with a download address but no update address is downloaded again every time AdGuard checks for updates, which used to undo an edit without a word. The page now notices and puts your edit back.

### Edit a userscript with AI

**Edit with AI…** in the cog takes one line about what should change. It opens Claude Code, Codex, opencode or Gemini CLI, whichever you have, in a terminal, with a prompt that names the script's file and tells the agent to leave the `==UserScript==` block alone. **Copy with source** copies the prompt with the script in it, for a chat in the browser, and **Paste from clipboard** takes the answer back. Before writing anything, it shows the line count before and after, and warns if the metadata block changed. **Configure agents…** chooses which agents are offered and in what order, and lets you edit their commands and the prompt, change the terminal, or add an agent of your own. The commands run without a shell, and a script's name goes to the agent as one argument, so it cannot turn into a command of its own unless you write a shell into a command yourself.

### Update userscripts automatically, if you want

A switch below the list installs new versions as soon as they are found. It is off unless you switch it on, because a userscript runs inside every page it matches. Even when it is on, it updates only scripts that are switched on and that you have not edited. It also leaves alone a script that you opened for editing in the last hour or that was saved in the last 15 minutes.

### Where a script came from, and a name of your own

**Script page** in the cog opens the page you installed the script from: Greasy Fork, Sleazy Fork, OpenUserJS, GitHub or a gist. **Author's homepage** opens the author's own page, when that is somewhere else. **Rename…** gives a script a name of your own, and so does the install dialog. AdGuard has no rename, so the name is kept by AdGuard UI, and `adguard-cli` goes on showing the original.

### A script that breaks AdGuard's update check is named

An enabled userscript that names neither `@updateURL` nor `@downloadURL` makes AdGuard CLI crash while it checks for updates. Safe Browsing, CRLite and the application check never run. The About page used to show the first line of the report as if it were an error. It now says AdGuard CLI crashed and names the script, and that script's row on the Extensions page warns about it.

---

## 1.14.1 — 1 November 2026

### No false warning on the Activity page after a crash

When the computer goes down without saving everything to disk, the end of AdGuard's log can be left as a run of empty bytes, and the first request logged after the restart is written straight after them. The Activity page counted that request as a line it could not read and warned that some of the log was in a shape it did not recognise. It now reads the request and leaves the empty bytes out, so a crash no longer looks like an AdGuard CLI update that changed its log.

### The warning on the Activity page has one frame

The warning that some of AdGuard's log could not be read was drawn as a frame inside a second frame, with an empty strip above it and no space between it and the figures below. It is now a single box with space under it, above the figures it is about.

---

## 1.14.0 — 25 October 2026

### Edit your own rules in the application

*Your rules* on the Filters page and *Your DNS rules* on the DNS page used to show only where the file was. Each now has a pencil beside its switch that opens the rules in the window. Write one rule per line; a count under the text says how many lines are rules. **Save**, or Ctrl+S, writes the file. If you close the editor with changes not saved, it asks first.

AdGuard does not notice when the file changes. After a save, AdGuard reads your web rules again straight away, if they are switched on. AdGuard CLI has no command to read the DNS rules again, so while protection is on, a notice offers **Restart** to start using them. Saving never switches your rules on: if they are off, they stay off.

### See what changed in AdGuard UI at any time

The About page has a *What's New* row under the version. It shows the last five releases, starting with the newest, from the changelog built into the application, so it works offline and asks GitHub nothing. Before this, the release notes were reachable only when an update was available.

### The Privacy setting says who gets the statistics

On the Protection page, the switch is now *Send anonymous statistics to AdGuard*, and the text above it says the statistics go from AdGuard CLI to AdGuard. AdGuard UI receives none of them and collects nothing about you.

### The request search has room under it

On the Activity page's *Requests* tab, the results scrolled right up against the search field and looked stuck to it. There is now a gap and a dividing line under the field.

---

## 1.13.1 — 25 October 2026

### The licence state catches up when the connection comes back

When AdGuard CLI cannot reach AdGuard's servers, it refuses every command with "Error while checking license status: Unable to connect, please check your internet connection". The Status page showed that under *Licence*, which is right, but kept showing it after the connection came back and protection was running again. Restarting protection did not clear it either. The licence is now read again as soon as AdGuard CLI answers, and after *Start*, *Stop* or *Restart* while it is not shown as active.

---

## 1.13.0 — 25 October 2026

### Find the rule that blocks a site, and allow the site

*Check a Website*, on the Diagnostics page, now takes a full address as well as a site's name, and says which rule in your filter lists blocks it and which list the rule is in. It matches the address against the lists that are on, so it answers for a site you have not opened yet, not only for one in AdGuard's log. Rules that apply only to a site's scripts, pop-ups or requests from other sites are listed with when they apply.

Beside that, an *Allowlist* row has an **Allow** button. It switches filtering off on the site with one rule added to your own rules, and AdGuard applies it straight away; **Remove** takes it back. The rule is `@@||site^$document,important`. Without `important`, a blocking rule marked important still wins.

The check also lists, from AdGuard's log, the addresses on the site that were blocked and the rule for each, every name under the site with how many of its requests were blocked, and the newest requests, so you no longer have to go to the Activity page for them.

### The request search has a tab of its own

The Activity page now has two tabs. *Overview* has the counts, the chart and the lists. *Requests* has the search, with the field at the top and the results below it. Before this, the search sat at the very bottom of the page, under four lists of ten. Clicking a site, rule or app in a list opens *Requests* with it already searched for, and so does the website check's link.

### Your own rules are shown as yours

A rule from your own rules was shown as belonging to AdGuard Base filter, because AdGuard's log gives it that list's number. It is now shown as yours, in the website check and on the Activity page, in *Rules That Matched Most* and in the request search alike. A rule that is no longer in the list the log names, nor in your own rules, is shown as no longer there.

---

## 1.12.2 — 22 October 2026

### Updating AdGuard CLI from the About page works with protection on

*Run in Terminal* handed AdGuard CLI's `update` to a terminal on its own, and AdGuard CLI will not update while protection is on. So with protection on, the terminal only ever said "You can't update while the proxy server is running". The terminal now turns protection off, runs the update, and turns protection back on. Protection stays on when you close the terminal: before this fix, a proxy started from that terminal stopped as soon as it closed. With protection off, the update runs on its own and protection stays off. When the update lands, a notice names the version now installed.

### A stable AdGuard CLI offered on the Beta channel

On Beta or Nightly, AdGuard offers a stable release as soon as one is out, but its update installs that channel's newest build, which can be older. On 22 October it offered 1.5.0 and installed 1.5.0-rc.3, every time it was asked. When that happens the About page now says so, and the button becomes *Switch to Release and Update*. It moves AdGuard CLI's update channel to Release, then runs the update.

---

## 1.12.1 — 18 October 2026

### A licence wiped out with AdGuard's settings file comes back by itself

AdGuard CLI keeps its licence, the device identity it is registered under, and its HTTPS certificate in one file, `adguard.conf`, which it rewrites on every command. On a machine that freezes under memory pressure or runs out of disk, that file was left empty, and AdGuard CLI started over without a licence. Re-activating meant replacing a device on the AdGuard account, and often a new certificate.

AdGuard UI now keeps a private copy of that file while the licence works, in `~/.local/state/adguard-ui/`, readable only by you. If AdGuard CLI loses its licence and the file has changed, the copy is put back. If that brings the licence back, a notice says so. If it does not, as when AdGuard's servers deactivated the device, the file is returned to how it was found. It also no longer runs two AdGuard CLI commands at once, and no longer cuts off one that takes too long, because cutting one off mid-save is what can empty the file.

---

## 1.12.0 — 17 October 2026

### Install AdGuard CLI from the window

When AdGuard CLI is not installed, the window no longer just says so. It offers *Install AdGuard CLI…*, which opens a terminal running the command from AdGuard's knowledge base, unchanged. You can pick the release, beta or nightly version first. AdGuard's installer downloads AdGuard CLI from GitHub, asks for your password to create `/opt/adguard-cli`, and asks whether to link it into `/usr/local/bin`. The password goes to the terminal, never to AdGuard UI. If no terminal can be found, the command is copied instead. The window notices the install by itself and moves on to activation and setup. On CPUs AdGuard does not build for, the page explains why there is no button. ([#51](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/51))

### AdGuard CLI in `/opt` is found

AdGuard UI now also looks for AdGuard CLI in `/opt/adguard-cli`, where AdGuard's installer puts it. Before, an install whose `/usr/local/bin` link had been declined was reported as missing.

### Switch AdGuard CLI's update channel

The About page has an *AdGuard CLI channel* row under the CLI's version: Release, Beta or Nightly, AdGuard's own update channel setting. Switching downloads nothing. AdGuard UI asks AdGuard straight away whether that channel has a newer build, and shows the answer beside the version. When there is one, the command that installs it is directly below, with *Run in Terminal* to open it in a terminal. AdGuard UI never runs that update by itself.

### AdGuard's update notice no longer shows up in the app

When a newer AdGuard CLI is available, AdGuard adds a two-line notice to everything it prints. AdGuard UI read those lines as part of the output. The About page's version row would have carried them, and starting, stopping or restarting protection would have answered with "You can update AdGuard CLI by running…". AdGuard UI now takes the notice out before reading anything, and shows it once, on the About page. It appears on Beta and Nightly today, and on Release as soon as AdGuard publishes a version after 1.4.13.

### The version row reads AdGuard CLI 1.5 correctly

AdGuard CLI 1.5 prints a list of its internal components under its version number, and the About page showed the whole list in the version row. It now shows the version alone.

## 1.11.2 — 15 October 2026

### Activity counts the requests of a browser updated while it runs

When a program is updated while it is running, AdGuard CLI logs its name with ` (deleted)` added and an escaped space, such as `"chrome\ (deleted)"`, until the program restarts. The Activity page read that space as a column break, so every such request was set aside as unreadable. On the reference machine that was 9,589 requests from Chrome and Claude Desktop. They are now counted under the program's own name, so an updated Chrome stays one row among the clients, and the Requests search finds them too. Requests already read before this version stay counted as unreadable, because the page does not read the log twice.

## 1.11.1 — 15 October 2026

### The tray icon survives an update

After *Update and restart*, the tray icon could disappear from the panel while the application went on running. The restart keeps the process ID. The tray named itself after that ID, so the new copy asked for the same name the old one had just released, and Ubuntu's AppIndicator extension dropped the new icon together with the old one. The tray now registers under the name the bus gives each connection, which is never reused. Chrome's tray does the same. This also covers the first update from 1.11.0.

## 1.11.0 — 14 October 2026

### A new icon

The application icon is now an emerald shield with a prohibition mark, with depth and a lighter rim so it stands out on both light and dark panels. Every size from 16 to 256 pixels was redrawn along with the scalable one, so the mark stays legible in a dock or a menu. The monochrome version that GNOME uses in symbolic contexts was redrawn to match.

### A certificate AdGuard switched to without saying so is now reported

After a licence activation, AdGuard CLI can start signing with a different certificate from the one installed on the machine. Chrome and Firefox then show a certificate warning the first time each site is opened. AdGuard then stops filtering that site, which is why a refresh made the page load. Every check here compared the browsers and the system with the certificate file AdGuard had last written, and that file still held the old certificate, so Diagnostics and Status said everything was fine.

AdGuard UI now compares that file with the copy AdGuard writes when it starts signing with a certificate. When they differ, Diagnostics reports *Certificate in use* as a problem, the Status page shows a notice under the panel, and the certificate group on the Protection page offers **Use This Certificate**. That button puts the certificate AdGuard really uses into the file. The group then shows how to replace the old one in the system and in the browsers, with the usual command and *Add to Browsers*.

Diagnostics also counts the connections browsers refused because of AdGuard's certificate since protection started, read from AdGuard's own log. The report shows only the number and the program names, never the sites. Ten or more in a day is reported as a problem, and on the Status page as a notice. A healthy machine logs at most two a day, from applications that check their own certificates.

### Firefox certificate password guidance

The certificate group now distinguishes the administrator password from a browser store’s own password. When Firefox does not trust AdGuard’s certificate, expandable instructions explain the NSS password prompt and how to import the current certificate or enable trust for identifying websites in Firefox. The instructions expand after a failed attempt to add the certificate to Firefox.

## 1.10.0 — 11 October 2026

### AdGuard UI updates itself with one click

AdGuard UI now checks once a day whether a newer version has been released. The first check comes a minute after it starts. When there is one, a notification, the tray menu and the About page offer **Update and restart**. It downloads the release from GitHub, checks the signature, installs it and restarts the application. The window comes back only if it was open. A `.deb` or `.rpm` install is upgraded by `apt-get` or `dnf`, and the system asks for your password. A tarball install in `~/.local` is upgraded in place without one. A copy built from source is never replaced.

Every file in a release is now signed with minisign, and the application installs nothing whose signature does not match the key built into it. The signature must also name the exact file that was asked for. `SHA256SUMS` stays in the release, but it cannot be used for this, because it sits beside the files it describes.

The daily check can be switched off on the About page, which says what it sends. That is the application's name and version, nothing about you or the machine. Earlier releases are not signed, so the first signed release has to be installed by hand.

### The Extensions page says when the browser helper is switched off

The browser helper that makes *Install* on Greasy Fork, Sleazy Fork, OpenUserJS and GitHub bring a script to AdGuard UI only works while it is switched on. AdGuard injects only the userscripts that are on. Once it was installed, the *From your browser* group disappeared, whether the helper was on or off, so a helper that had been switched off left *Install* opening the script as text and nothing anywhere said why. The group now stays while the helper is off, says that this is why *Install* does nothing, and has a *Turn on* button. The hint after pasting an address by hand now appears in that case too.

### The source of a redirected userscript is readable again

When a userscript's *Install* link redirected, the *Add this userscript?* question put *Redirected from* and the link's host under *Source*, and that line took the room the source itself needed: `raw.githubusercontent.com` read `raw.gi… nt.com`, and the line under it broke in the middle of the other host. *Redirected from* is now a row of its own, below *Source*, with the link's host whole beneath it, and *Source* keeps the width for its value.

### Opening the window no longer switches protection off after a lost licence

AdGuard CLI without a licence stops a running proxy when it is asked for its version, and when it is asked to activate. The About page asked for the version at every start-up, so after a lost licence, opening AdGuard UI was enough to turn protection off. The version is now read only while the licence is active. When *Activate…* stops a proxy that was running, the application starts it again as soon as the licence is back.

### The tray warns when AdGuard will not say what it is doing

When AdGuard CLI refused `status`, most often after losing its licence, the window said *Protection state unknown* while the tray went on showing the last state it had read, sometimes hours old. It now shows the warning icon and *state unknown*, and greys out *Start proxy*/*Stop proxy*, which AdGuard would refuse anyway. Under `--background` the tray is the only thing on screen.

### A lost licence no longer gets the running proxy stopped

When AdGuard CLI lost its licence, it refused every command, `status` included. Opening the window then made the application treat the user's running proxy as a leftover from an earlier session and stop it, because the refused `status` was read as "not running". A start that failed while unlicensed did the same. A process is now stopped only when `status` answers and says the proxy is not running. A refusal stops nothing.

### AdGuard CLI is run about thirty times less often

Every `adguard-cli` command rewrites AdGuard's configuration files, including `adguard.conf`, which holds the licence, even when nothing in them changes. The Status page ran `adguard-cli status` every two seconds, which came to about 27,000 rewrites a day. Each time AdGuard CLI lost its licence, its own log shows it rebuilding that file from scratch, so the application now checks locally whenever it can. Every two seconds it compares `proxy.yaml` and the running AdGuard processes with the last reading. It runs `status` only when one of them changes, after its own start, stop and restart, every ten seconds while AdGuard refuses it, and otherwise once a minute. A proxy that stops or starts is still noticed within two seconds. A licence that lapses while the proxy runs can take up to a minute to show.

### Long notifications wrap instead of being cut off

A notification at the bottom of the window showed one line and cut the rest off with "…", so a sentence such as the one *Check now* gives while AdGuard has not yet seen the log-in ended mid-word. They now wrap onto as many lines as they need. That includes the error messages passed on from AdGuard CLI.

### Activation finishes by itself once AdGuard sees the log-in

After you logged in with the activation link, often replacing a device on the way, the licence row went on saying *Waiting for you to log in*, and *Finish activation* answered *Not activated yet* however often it was pressed. That button ran `adguard-cli activate` a second time, as the CLI's own message asks. Measured across three real activations, that run never completes anything. AdGuard CLI picks the log-in up by itself when it next checks with AdGuard's servers, which it does about once a minute while it has no licence. The page now notices that moment from its regular `status` read, turns the licence row to *Active* and says *AdGuard is activated*, usually within a minute of the log-in. A licence lost to the network comes back the same way once AdGuard can be reached. The button is now *Check now*. It only reads the licence, and never runs `activate` again.

---

## 1.9.1 — 10 October 2026

### Userscripts behind a redirect install

AdGuard CLI does not follow redirects, so a userscript whose *Install* link passes through an install counter or a short link — answering `302` with the script's real address — was shown in the *Add this userscript?* question and then failed on *Add*, with AdGuard's log reading `Download failed with status code: 302` ([#29](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/29)). The question already follows the redirect to read the script; *Add* now gives AdGuard the address it was read from, and the *Source* row names that host — whose code it is — with *Redirected from* and the link's own host beneath it. An address pasted by hand that AdGuard refuses is followed the same way and tried once more if it leads somewhere else.

### Activating after a lost licence may, not will, bring a new certificate

1.9.0's *Activate…* question said activating had, every time so far, made AdGuard CLI generate a new HTTPS certificate. Later activations on 4 October 2026 started cleanly on the old one, so the question now says it often does, and what it says about browsers applies only if it happens.

---

## 1.9.0 — 4 October 2026

### A licence lost to the network says so before it is activated again

After a licence check that cannot reach AdGuard's servers, AdGuard CLI treats itself as not activated and refuses every command — for over two hours on one occasion — until `activate` is run, with nothing in its refusal saying the network was the cause. The application now reads the reason from AdGuard's own `app.log`: the licence row and the Status panel say AdGuard CLI could not reach its servers, and *Activate…* asks first, saying that activating needs a working connection and has, every time so far, made AdGuard CLI generate a new HTTPS certificate.

### Browsers that trusted AdGuard's old certificate get the new one

When AdGuard CLI generates a new CA, every browser that trusted the old one fails every filtered HTTPS page — and still holds the old certificate under the same name. A browser store holding an earlier AdGuard CA is now updated by itself while protection runs: the old copies removed, the current CA added as AdGuard's installer adds it, and a notice naming the browsers to restart. A store that never held AdGuard's CA is still changed only by *Add to Browsers*, which now also replaces old copies rather than adding beside them.

### Install userscripts from the browser

The *Install* button on Greasy Fork, Sleazy Fork, OpenUserJS and GitHub can now bring a userscript to AdGuard UI instead of opening it as text, as AdGuard for Windows and Android do ([#29](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/29)). AdGuard CLI's proxy does not catch those clicks itself, so it takes a small userscript of this application's own, offered on the Extensions page under *From your browser*, right below the address field, and added with one press. Paste a script's address by hand and a banner points at the helper as well, once per run. With it in place, a click opens AdGuard UI at the Extensions page and asks *Add this userscript?*, showing what the script says about itself — its name, version, description and the sites it runs on — beside the host it comes from, rather than an address full of `%20`.

Any web page can send such a link, so nothing is installed without a yes. Cancel is the default answer, and *Add* stays greyed out until the script has been read and for two seconds after the question appears, counting down, and again whenever the window loses focus, so a click aimed at the browser cannot land on it by accident. Several links in a row are asked about one at a time. The browser asks once whether to open AdGuard UI, and the script needs HTTPS filtering for the browser to be on.

Removing a userscript asks more readably, too: the question names the script and the host it came from, with its address folded away, copyable and openable, instead of printed in full.

---

## 1.8.1 — 3 October 2026

### A network that is down no longer reads as a bug in the application

With no route to AdGuard's servers, `adguard-cli` cannot check the licence and refuses every command with `Error while checking license status: Unable to connect, please check your internet connection` — on its standard output, with its usage listing on the error stream. The Status page showed that listing under *"adguard-cli rejected `status`"*, as if the application had built a bad command line. It now shows the CLI's own sentence, and — unlike a licence that is not active — offers no activation, since nothing says the licence is missing.

---

## 1.8.0 — 3 October 2026

### An .rpm for Fedora

Every release now carries `adguard-ui-<version>-1.x86_64.rpm` beside the `.deb` and the tarball, built in a clean Fedora 43 container and listed in `SHA256SUMS` with the others. It installs on Fedora 43 and later ([#20](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/20)):

```bash
sudo dnf install ./adguard-ui-1.8.0-1.x86_64.rpm
```

It holds the same files as the `.deb`, in the same places, plus the licence under `/usr/share/licenses/adguard-ui/`. Its library requirements are worked out from the binary when it is built, not written down by hand, and the release is not published until the package has been installed and verified in the container that built it. As with the `.deb`, it does not require AdGuard CLI, because no Fedora package provides it: install that from AdGuard first. `sudo dnf remove adguard-ui` takes it out again and leaves nothing behind.

`make install` now builds and installs the `.rpm` with `dnf` on a machine that has dnf and no apt, and `make rpm` builds it without installing it. Rebuilding the same version and running `make install` again reinstalls it, rather than dnf reporting "Nothing to do" and keeping the old build.

### Fix certificate finds Fedora's terminal

**Fix certificate** opens a terminal running AdGuard's `cert` command, and it tried a list of terminals that did not include Ptyxis — the default on Fedora Workstation since Fedora 41, where GNOME Terminal is no longer installed. It is now tried right after GNOME Terminal. On KDE Plasma, Konsole was already on the list.

### Built and tested on Fedora too

Every pull request is now built and tested on Fedora 43 as well as on Ubuntu 26.04. The whole suite passes on both, with the same counts.

### What this release does not do

KDE Plasma is not yet verified beyond a smoke test: the `.rpm` installs and the application starts on Fedora 44 KDE Plasma. Plasma has a tray of its own, so the tray icon should appear there without the extension GNOME needs — but the icon's look, clicking it, raising the window from it and starting at login have not been checked on Plasma. If something looks wrong there, say so in [#20](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/20).

---

## 1.7.1 — 3 October 2026

### A failed start stays on screen, and says what to do

When AdGuard refused to start protection, the application showed a toast that vanished in seconds and the Status page went on saying "Protection is off". The failure now stays on the main panel — **Protection could not start**, the reason AdGuard gave in its own words, and **Retry protection** — until the proxy is confirmed running. It lasts for the session and is not saved between launches.

AdGuard CLI can report this refusal and still exit with success, and its message for a missing certificate, `Failed to start the AdGuard proxy server: No certificate`, was not recognised as a failure at all. It is now.

### Fix certificate

For a missing certificate the panel adds **Fix certificate** beside Retry protection. It opens a terminal running AdGuard's own `cert` command, so the password and the question about trusting the certificate on this computer are asked there, and this application never sees the password. If no terminal can be found, the command is copied instead.

`cert` generates a new certificate **before** it asks about trusting it, so closing the terminal at that question leaves a certificate that exists and that the system does not trust: protection starts, and HTTPS sites in browsers that use the system store show warnings. The application now says so:

- While the proxy is running with HTTPS filtering on, Status shows a **certificate is not trusted** panel until the system trusts it. It goes away by itself.
- The tray icon turns to a warning triangle, its tooltip reads "certificate not trusted", and its menu offers **Fix certificate…**. That is the only place this is visible when the application starts hidden in the tray. A proxy that is serving nothing still takes priority and reads "not filtering".

**`cert` cannot repair every untrusted certificate, and the panel says which kind it is.** When an older certificate of the same name is already installed in the system, AdGuard's `cert` and its installer both stop at the old file and report success, leaving the system exactly as it was. In that case the panel names the cause and its button reads **Show the fix**, which opens the Protection page, where the command that works — it removes the old certificate first — is shown with this computer's paths and a copy button. Nothing is run for you: that command needs `sudo` and deletes a file from the system's trust store.

Only the system's store is checked here. Browsers' own stores are on the Protection page, as before.

**Arriving at the fix is marked.** *Show the fix* scrolls the Protection page to the certificate group and pulses its edge twice in the warning colour. The group then stays tinted, with its copy button in the accent colour and keyboard focus on it, until you copy the command or the problem is gone. Copying says what comes next — run it in a terminal; the page updates when it has worked — and when the system does trust the certificate, a notice says so. With animations turned off in the system settings the pulse is skipped and the tint is what remains. The same happens from Diagnostics: a certificate problem, or a browser store missing the certificate, now leads to that group instead of to the top of the page. The group looks as before when you reach the page any other way.

### No more "Settings reloaded" every few seconds

AdGuard CLI rewrites `proxy.yaml` even while it is only being asked for its status, and a read at the wrong moment saw an empty or half-written file. The application took that for an edit of every setting, cleared and restored them, and showed "Settings reloaded — proxy.yaml changed" again and again. An empty or non-mapping file is now ignored, and a changed file is read a second time 25 ms later before it is believed. This guards against partial writes; it does not make AdGuard's writes atomic.

### What this release does not do

It does not find out why a certificate or licence went missing in the first place, and it does not reset, regenerate or trust anything by itself. The only thing that touches the certificate is the command you choose to run from **Fix certificate**, in your own terminal.

---

## 1.7.0 — 1 October 2026

### An Activity page

The first item of [#21](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/21). A new page under Status shows what AdGuard has done with this computer's traffic: how many requests there were, how many were blocked or modified, and how much data moved, for today, the last 7 days or the last 30. A chart shows them by hour or by day. Below it are the most blocked sites, the most requested sites, the rules that matched most (with the filter list each came from) and the apps behind the traffic.

AdGuard keeps its own log for only a few days, so AdGuard UI counts it as it goes: at launch and every ten minutes after, in the background too. **Only counts are kept**, in `~/.local/state/adguard-ui/activity.sqlite`, readable only by you. It never stores the address of a page, what was searched, or when in a day a site was visited. Counts older than 90 days are deleted, and **Clear History…** deletes the rest. If a future AdGuard CLI writes its log in a shape this version does not recognise, the page says so rather than showing wrong figures.

### A Diagnostics page

The second item of [#21](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/21). A new page between Extensions and About lists every check this application already makes, one row each, marked as passing, failing or unknown: the CLI's version and licence state, the proxy's state, mode, endpoints and process, whether the root helper is alive and AdGuard's own requests are getting through, the helper's setup, the certificate, each browser's integration, and DNS.

**Copy report** puts the same lines on the clipboard as plain text for a bug report. It shortens your home folder to `~` and never includes your licence key, e-mail, network addresses or anything from your browsing.

Each problem says what fixes it, and clicking it takes you to the page that has the fix: Status for a restart or activation, Protection for the certificate and browser commands, Advanced for the root helper, DNS for the listen port. The page is read when you open it and when you press refresh, and it changes nothing itself.

### Browsers' own certificate stores are checked

The third item of [#21](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/21). Firefox and Chrome keep certificate stores of their own and ignore the system's, so a machine that trusts AdGuard's certificate could still fail every filtered page in the browser you actually use, and nothing here could tell. AdGuard UI now reads those stores: every Firefox profile, the store Chrome, Chromium, Edge, Brave and Vivaldi share, and the snap versions of both.

Each is reported as trusted, missing, or holding the certificate without trusting it to identify websites. Only the current certificate counts: an older AdGuard certificate of the same name, left from before it was regenerated, does not. The Protection page names the browsers that are not set up and shows AdGuard's own installer command for them. That command needs no password once the system itself trusts the certificate. AdGuard's installer only finds Firefox's default profile by itself, so any other profile is named in the command with the installer's `-f` option. Diagnostics lists each store on a line of its own, numbered rather than named so the report stays safe to post.

Nothing is written to any browser's store; the stores are only read.

### Search single requests

The Activity page has a **Requests** group below its lists. Type a site, an address, an app or a rule, and it shows the matching requests newest first: when, which app, over what, what became of it, and the rule and filter list that decided it. A menu narrows it to blocked, modified, allowed or passed requests. Clicking an entry in any of the four lists above searches for it.

The search reads AdGuard's own log each time and **keeps nothing**, so the counts-only history is unchanged. It reaches back as far as AdGuard keeps its log, a few days, and the group says how far that is.

### Choose how long counts are kept

**Keep counts for**, under History, offers 7 days, 30 days, 90 days or a year. Ninety stays the default. A shorter choice asks first, then deletes the older counts at once.

### Check one website

Diagnostics has a **Check a Website** group. Name a site that does not load, or loads with ads, and it is checked from end to end. It lists any problem on this computer first, since that breaks every site. Then it looks the name up and opens one connection to port 443, which shows a DNS block or a site that does not answer. AdGuard's log shows how many requests went to the site, what became of them, and which rules and filter lists decided them. It says whether the site is in AdGuard's HTTPS exclusions and whether AdGuard actually decrypted it, and whether the browser reached it over QUIC with HTTP/3 filtering off.

Each finding leads to the page that changes it: the requests to Activity, a blocking rule to your own rules on Filters, a DNS block to the DNS page, QUIC to the HTTP/3 switch. A rule that blocked something is shown as a fact, never a fault, because blocking is what rules are for. The results sit in one tinted panel headed with the site's name, apart from the checks on this computer below it, and **Clear** in that panel removes them. Nothing about the site is kept, and it is not in the copied report.

### HTTP/3 in Diagnostics

The HTTPS section now says how much of AdGuard's log went over QUIC, how much of that was blocked, and how much was logged with no action. With HTTP/3 filtering off, the line leads to the switch.

### Save the diagnostics report

**Save…** beside **Copy report** writes the same text to a file, named with the date and time.

### Add the certificate to browsers with one click

**Add to Browsers**, on the Protection page's Browsers row, adds AdGuard's certificate to every browser store that lacks it. It runs the same `certutil` step AdGuard's own installer runs for each browser, with the `certutil` AdGuard ships. It needs no password and changes only your own files. Each store is read again afterwards, and success is reported only when the store trusts the certificate. The system store needs `sudo`, so it stays a command to copy.

### Flatpak browsers and newer Firefox profiles are checked

The certificate check also reads Flatpak Firefox, Chrome, Brave, Edge, Vivaldi and ungoogled Chromium, and Firefox profiles under `~/.config/mozilla`. AdGuard's installer does not know these places. A Firefox profile there is named in its command with `-f`. A Flatpak Chromium-based browser is out of the installer's reach, so **Add to Browsers** is the fix, and the group says so.

### Browsers you do not have are no longer listed

Password managers and other extensions' helpers create a folder for every browser they support, whether or not that browser is installed. AdGuard's browser-integration check took any such folder as an installed browser. A folder that holds nothing but those helpers' files now does not count. The Protection page uses the same check and is corrected with it.

---

## 1.6.1 — 18 September 2026

### Fix a misleading activation prompt

The Status page could show **Activate…** and a program path as the licence state
even when the licence was active. The error reader searched the CLI's entire
help output for licence and activation wording, so the listed `activate`
command could turn an unrelated failure into an activation requirement.

Only the actual error message is checked now. An unrelated failed licence read
is reported as an error without offering activation. Regression tests cover
help output on its own and following an unrelated error.

### Keep licence actions inside the card

**Activate…** and **Finish activation** now sit on the right of the licence's
State row, vertically centred beside its explanation, instead of floating below
the card. Active licences continue to show neither button.

---

## 1.6.0 — 26 August 2026

### The DNS Security filters could not be switched on either

[#13](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/13), and it is [the defect 1.2.0 fixed for the Annoyances group](#the-annoyances-group-could-not-be-switched-on-at-all), still open on the other page. Seventeen lists: `Phishing Army`, `Malicious URL Blocklist (URLHaus)`, `Stalkerware Indicators List`, `ShadowWhisperer's Malware List` and the rest of the DNS catalogue's **Security** group. The switch sprang back, a message appeared about an agreement to terms nothing had shown you, the list was quietly left subscribed and switched off, and the workaround was again to enable it in a terminal.

**The last fix ruled the DNS page out on the strength of a name.** AdGuard gates a filter group behind an agreement typed at a prompt, and this application runs the CLI with stdin closed, which that prompt reads as *no*. The gated group is number 4 — and group 4 of the HTTP catalogue is *Annoyances* while group 4 of the DNS catalogue is *Security*, two categories with nothing in common. Testing the number bare would obviously put a disclaimer about violating websites' terms of use in front of the DNS malware lists, so the DNS half was exempted and left untested.

It was already there. **The CLI gates on the number**, so `adguard-cli dns filters add 18` really does read out the annoyance-filter agreement before declining to enable `Phishing Army`. Measured this time rather than reasoned about: all 62 lists the reference machine had not already added were added once with stdin closed and removed again, and exactly the 17 members of group 4 refused. General, Other and Regional ask nothing.

So the same dialog now appears on the DNS page, and it opens by explaining itself. On the Filters page AdGuard's wording matches the question — you are switching on an annoyance filter, and here is what AdGuard says about annoyance filters. On the DNS page it does not, and a disclaimer about cookie notices shown bare over `Stalkerware Indicators List` reads as a bug rather than as a question. The dialog therefore says in our own words that the list is not an annoyance filter and that AdGuard asks about one anyway, and only then shows AdGuard's text — unchanged, as on the other page, and marked as AdGuard's.

**What the fix leaves behind is a rule about evidence.** A group's name is what to tell a user; it is never a measurement of what the binary does. The gate is now covered by a test that reads both catalogues and one that runs the real prompt against both, which is the part that was missing when a plausible reading of two names was allowed to stand in for trying it.

### And it notices one that has stopped filtering for any other reason

[#14](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/14), a follow-up to the check below. That one watches AdGuard's root helper, so it catches a dead root helper and nothing else. Anything else that stops traffic reaching the proxy still looked, from the Status page, exactly like protection working.

This one does not care what the cause is. AdGuard's own client sends a request through the proxy about once an hour and writes the result to its log, so whether filtering is *happening* can simply be observed. When those requests stop succeeding, nothing is getting through, whatever the reason.

**The obvious version of that rule does not work, and finding out cost the interesting part of this change.** The issue proposed it as *nothing has succeeded since this proxy run started* — and, replayed against the fourteen days of logs it was drawn from, that catches **none of the five days that were spent unprotected**. Every one of those bypasses began part-way through a run that had been filtering happily for hours beforehand, so every run carries successes and the rule never fires. The run that produced the seventeen-hour failure on 25 August holds 190 of them.

What separates the two states is the *trailing* requests — the ones after the last success. Grouped that way, the fourteen days fall apart cleanly: a run that was filtering never went beyond **two** failures or **an hour** without a success, and a run that was bypassed never came in under **nineteen** failures or **eighteen hours**. There are exactly five long spans and they land on exactly the five bad days. Replaying the finished rule every half hour across the whole fortnight reports a bypass 522 times, and **every one of them falls inside a span that really was unprotected**.

It takes about two hours to notice, which is one to two of AdGuard's ping intervals, so it corroborates the root-helper check rather than racing it: a dead helper is still reported the instant it appears, and this speaks for the failures that leave no corpse behind. The panel says so in its own words — it names what was seen to fail rather than a mechanism it cannot claim to know.

**A failed request does not say where it failed**, and the first version of this leaned on it as though it did. AdGuard's hourly check answers `502` when nothing is reaching the proxy — and it answers `502` when the proxy is perfectly healthy and the server it is checking, or your network, is not. Nothing on the log line separates the two: across ten log generations, every one of the 256 failures looks identical to the others.

What separates them is the rest of the log. A bypass takes traffic *away* from the proxy, so the proxy's log falls silent — measured at between 0.1 and 5 entries an hour inside the five bad spans, against 1,036 an hour the rest of the time. A dead server leaves your traffic arriving and failing at the proxy, so its log keeps filling. So a warning now needs both: AdGuard's own checks failing **and** nothing else getting through either. Replaying the fortnight with that requirement changes nothing — the same five spans, the same 522 readings — and it means a filter server going down while you browse normally can no longer be reported as a bypass.

One case is still indistinguishable, and the panel says so rather than pretending otherwise: **a machine that has been powered on and off the network for hours looks exactly the same from here.** So the wording names what was actually seen — the checks failing, and nothing else arriving — offers that reading in a closing sentence, and makes the cache advice conditional on pages still showing ads. The root-helper warning beside it keeps stating its cause flatly, because that one was measured.

**It is built to go quiet rather than to cry wolf.** AdGuard's log format is undocumented and is not promised to anyone, so a future version will eventually write something this cannot read. A line is therefore used only when it is recognisable beyond doubt — sixteen fields, of which the eighth is an HTTP status code, which no other column on the line could be mistaken for — and anything else is treated as no evidence at all. A version that renames the client or moves a column switches the check off instead of setting it off, and a test that reads the real log is what will notice it has happened.

The cost is a few megabytes read every five minutes, off the main thread, with no network, no privilege and no subprocess. What it learns is tied to the proxy run it learned it in, so **a restart from anywhere** — this app, a terminal, a service manager — expires it and the next reading goes back to the log immediately. A cured install cannot go on reporting a bypass over the very restart that fixed it.

### The Status page notices a proxy that is running and no longer filtering

**"Protection is on" was able to sit over a browser full of ads.** `adguard-cli status` reports what is configured and what is listening, and never whether traffic reaches it, so every reading this page had was consistent with nothing being filtered at all.

Measured on the reference machine on 25 August 2026: AdGuard's root helper died at 03:01 with the daemon still serving, and for the next seventeen hours `status` reported a running proxy with system-wide filtering enabled while nothing was filtered. Reading back through the rotated logs, five of the previous twelve days had gone the same way. The cure each time was the **Restart** button that was sitting there all along, with nothing on screen to suggest pressing it.

This is not this application's bug to fix. It is [`AdguardTeam/AdGuardCLI#136`](https://github.com/AdguardTeam/AdGuardCLI/issues/136), closed *Resolution: Done* on 1 August 2026 with a fix bound for the nightly channel — and v1.4.13, published three months earlier, is still the newest build on the release channel. Until that changes, an install tracking releases has it. What a wrapper can do is notice, and AdGuard's own engineer named the check when narrowing that issue down: whether the `adguard_root_helper` process is still running.

So the hero panel gains a state between on and off. It reports a **contradiction**, never a single fact — `status` says running *and* the helper is positively seen to be dead — and it acts only on a corpse it can see, never on a helper merely missing. An absence has too many innocent readings, and a false alarm would teach you to disregard the one indicator that will eventually be telling the truth.

**It says which failure happened, because a dead helper does two different things.** In `auto` mode the redirect stops and nothing is filtered, silently. In `manual` — the CLI's default — only the HTTP proxy breaks, while the SOCKS5 proxy beside it serves normally, so a SOCKS5 user is told what actually stopped rather than that nothing is filtered.

**The panel mentions your browser cache, and that is not padding.** Pages loaded during a bypass were fetched unfiltered and cached that way, so a restart fixes the next request and leaves the ads already on disk — measured, where a restart alone left one site serving ads from Chrome's cache until it was cleared. Told only to restart, you would reasonably conclude the restart had not worked.

### The tray says it too

`--background` is what the autostart entry runs at login, and it presents no window, so the tray icon is the only thing you see. It now shows a warning glyph rather than the high-security shield, and reads *AdGuard — not filtering* rather than *running*.

Its menu gains **Restart proxy** in that state and only in that state — the one thing measured to clear a bypass, offered where there is no window to reach the Status page's button on. It stays hidden otherwise: a restart is a second of no protection, not something to leave lying in the menu of an install that is working.

### A setting that is on and doing nothing says so

While bypassed, *System-wide filtering* went on reading a green **Enabled** beside a panel saying protection reached no traffic. Both were true — the setting is on, and it is doing nothing — but on one screen they read as a disagreement, and the green is the half you believe.

It now reads **Enabled, not in effect**. The word changes and not only the colour, which is the rule those rows are built on: colour carries the same fact as the word and never instead of it, so the row survives being read by someone who cannot tell the two greens apart.

---

## 1.5.0 — 15 August 2026

### An Extensions page, for the userscripts AdGuard runs

Asked for in [#9](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/9),
carrying feedback from **Aggressive_Bad_7344**: a place to see the installed
userscripts, switch each on and off, add one, and remove one. It is the fourth
feature here to arrive from outside, and the first that reverses a decision this
project had taken twice.

**Userscripts were out of scope, on a fact that stopped being true.** Both
earlier decisions rested on AdGuard's own statement — still in the shipped
`proxy.yaml` — that only AdGuard Extra is supported: one switch, for one script,
that ships already enabled. A page for that is navigation without content, and
the scope note said to re-check when AdGuard CLI moved. It has. Measured against
1.4.13, arbitrary third-party userscripts install and run alongside AdGuard
Extra, so the page has an unbounded list of things you chose, which is what makes
it a page.

Each row carries the script's name and, where the metadata has one, its version
and description — read from the userscript's own metadata file rather than from
`adguard-cli userscripts list`, which prints neither. Names and descriptions are
localised where the script supplies translations, in the same way filter names
already are. Beside each row: a cog with **Homepage** and **Reinstall**, and a
trash behind a confirmation that names the URL the script came from, because that
URL is the only way back.

**Reinstall says what it will do before doing it.** Re-installing is how a
userscript is updated, and it also switches a disabled script back on — measured,
with no way to ask it not to. So the confirmation mentions that, and only when it
applies.

**One row cannot be used, and says so instead of pretending.** AdGuard matches a
userscript by substring against every installed script's name and id, with no way
to be more exact, so a script whose id is contained in another's cannot be
switched or removed at all — not from here, and not from a terminal. Where that
happens the row still shows the script and its state, takes a warning icon, and
explains that the collision is what is in the way; its switch, trash and cog are
all inert rather than offered and then failing. This is AdGuard's limit rather
than the application's, and the row says which.

**AdGuard's own four are offered without you having to find them.** AdGuard for
Windows and Mac come with four userscripts — Extra, Popup Blocker, Assistant and
Web of Trust — where AdGuard CLI ships only Extra. A *From AdGuard* group lists
whichever of them you do not have, with an **Add** button each, and adds them in
the state AdGuard's own applications use: Extra and Popup Blocker switched on,
Assistant and Web of Trust switched off. A script you already have drops out of
that list rather than appearing twice, so an empty group means you have all
four.

**Nothing is installed unless you press Add.** A userscript runs inside the
pages you visit, and this application does not fetch or run one on its own
initiative any more than it performs a privileged operation on its own. The
addresses are AdGuard's, over https, and the versions come from whatever AdGuard
is serving rather than from a list here — their URLs are channels, so they stay
current on their own.

**Adding one takes a web address.** AdGuard installs userscripts only over http
or https — a file on your computer is refused, unlike a custom filter list, which
can be added from a path — so the group says so above the field rather than
letting a paste fail with a message that explains nothing.

Switching a script on or off in a terminal moves the row here, like every other
setting this application watches: a userscript is enabled precisely when
`proxy.yaml` lists it, so that file is the state rather than a copy of it.

![The Extensions page](docs/screenshots/extensions.png)

Nothing here reads, runs, or vouches for a userscript's code. **Edit** and
**Storage**, which AdGuard for Windows offers in the same menu, are deliberately
absent: each is a feature in its own right, and neither is something this
application has any other reason to contain.

### The removal button now greys its own row while it asks

Found by reading the code rather than reported
([#5](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/5)): the trash
button on a custom filter list asked *Remove this filter list?* without greying
anything out first, so nothing on the row stopped a second click landing in the
moment before the dialog appeared. Two clicks fast enough — a physical
double-click, not anything anyone does on purpose — opened two dialogs for the
same list, and answering both left a *Filter not found* toast behind an
otherwise successful removal.

**Nothing could ever be lost by it, and it is listed here as tidiness rather
than as a data-loss fix.** AdGuard never reuses a filter's id, so the second
command had nothing left to delete and could only be refused; what it cost was a
duplicated dialog and a toast that read like a failure.

The row now goes insensitive the moment the button is pressed and stays that way
until the question is answered — the switch and the trust padlock with it, so
nothing else can be started against a list that is already being asked about.
Cancelling puts the row straight back, and confirming leaves it grey for the
length of the removal, as before. That is what every other control on this page
already did, and this was the one that did not.

---

## 1.4.0 — 14 August 2026

### The window remembers how big it was

Asked for from the outside ([#3](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/3)): the
window opened at 880×720 every time, so anyone who preferred it a different
shape resized it again at every launch. It now opens at the size you last left
it, maximized if that is how you left it.

The size is written to `~/.local/state/adguard-ui/window.state` — ours, not
AdGuard's. Nothing about your configuration is in it, and deleting it puts the
window back to 880×720. It is a plain text file with three keys in it and a
comment saying what it is for, because the person who finds it will have gone
looking for exactly that.

It is saved as you resize rather than on the way out, and that is a measured
choice rather than a careful-sounding one: a `SIGTERM` — a logout, a session
ending — emits none of the signals a window would, so an application that saved
only when asked to quit would lose the whole session's resizing at the moment
you could least explain what happened to it. The two exits that *are* signalled,
closing the window to the tray and *Quit* in the tray menu, write it immediately
rather than waiting for the pause after a resize to elapse.

**The position is not remembered, and it is worth saying plainly that it never
will be.** The request asked for the location too, best-effort, on the
understanding that some desktops allow it. None do. GTK4 removed the calls that
move a window and read where it is, and put nothing in their place; Wayland
gives an application no way to ask where its own window is, because placement
belongs to the compositor there. This is not something the toolkit has yet to
add — it is a boundary, and an application that stored coordinates would be
storing numbers it could never use. What the release notes for a future GTK
would bring is the compositor restoring the window itself, with the application
storing nothing.

A saved size is checked before it is used. One larger than any display attached
right now — a laptop that spent yesterday on a wide desk — is cut to fit rather
than discarded, so the window comes back as big as the screen allows. A file
that is truncated, edited into nonsense, absurdly large, or written by some
later version keeps whatever is still legible in it and falls back per key for
the rest. There is no state a file can be left in that opens the window somewhere
you cannot reach it.

Under `--background` the window is built and never shown, and nothing is written
in that case: a window nobody has seen has no opinion about how big it should be.

---

## 1.3.0 — 13 August 2026

### An About page, with a manual update

Asked for from the outside ([#4](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/4)): a
way to update AdGuard's filters and check for a new version without opening a
terminal. It arrives as a new **About** page, last in the sidebar, which also
gives the application somewhere to show two things it had never shown at all —
its own version and the AdGuard CLI's, with the path the CLI was found at.

One button updates the filter lists, DNS filter lists, userscripts, Safe
Browsing data and certificate revocation data, and asks whether a newer AdGuard
CLI has been released. Each component is reported in AdGuard's own words. There
is deliberately no summary count: Safe Browsing and certificate revocation
answer *Updated* on every run of a working install, so a count would read the
same forever while appearing to describe your machine.

A component that fails says so and invites another attempt, which is what the
measurements support — failures were common and cleared on the next run every
time. The Filters and DNS pages are re-read when their catalogues actually
moved.

A row above the button says when new filter data last arrived, read from the
filter databases rather than fetched. It says *changed* rather than *checked* on
purpose: AdGuard's daemon refreshes on its own every few hours, and the
timestamp behind the row moves only when something actually came down — so a
long gap means the lists have not been revised, not that nothing has looked.
This is why there is no check-on-launch setting: it would re-do at every launch
what the daemon did a few hours earlier, and under `--background` it would fire
at login with no window to report into.

A second button checks whether a newer **AdGuard UI** has been released, which
nothing in the application could tell you before — the version row was a string
with nothing behind it. It is the only request this application makes of its
own, so the group discloses that above the button: it asks github.com, it names
the application and its version, and it carries nothing about you or the
machine. It happens only when pressed — never at launch and never on a timer —
and it reports rather than installs, because releases are a `.deb` and a tarball
with no apt repository behind them.

The client uses the platform certificate verifier rather than bundled roots, and
that is measured rather than idiomatic: on a machine filtering system-wide,
AdGuard intercepts this very connection and re-signs it with its own CA, which
lives in the system trust store. Bundled roots would fail on exactly the
machines this application is for.

**An available application update is reported, never installed.** Updating
AdGuard replaces its privileged helper, and this application performs no
privileged operation of its own, so it names `adguard-cli update` and leaves
running it to you. Automatic checks and a tray entry are both deliberately out
of scope; the issue records why.

### Trusted custom filters, as a control on the row

Asked for from the outside ([#2](https://github.com/dominik-najberg/AdGuard-UI-Linux/issues/2)): a
custom filter list's *trusted* state was visible in the catalogue and changeable
from a terminal, and nowhere in this application. Trusting a list lets it run
scriptlets in the pages you visit — script chosen by whoever writes the list —
so it is the one setting here that hands a third party something.

- **A padlock between the switch and the trash**, on custom HTTP rows and
  nowhere else. The row already had to keep *off* and *gone* apart, which is why
  removal is a suffix button rather than a gesture; trusted is a third outcome
  and gets a third shape. It is a plain button, not a toggle: a toggle's state
  moves under your finger, so the row would read *trusted* for the length of a
  dialog you might then cancel.
- **The trusted state is legible without hovering** — a warning icon in the
  margin and a sentence under the name saying what the list may do. That
  sentence displaces the list's own description for as long as trust is granted,
  which is how the Protection page already resolves the same competition.
  Untrusted rows are unchanged and say nothing: that is the default, and forty
  rows announcing it would bury the one row that is not.
- **Granting trust is confirmed and withdrawing it is not.** A dialog in front
  of the safe direction is one you learn to click through before reaching the
  one that matters. Cancel is the default and the escape route.
- **DNS lists and catalogue filters do not get the control**, for three
  different measured reasons — `adguard-cli dns filters` has no `set-trusted`
  subcommand at all, AdGuard refuses a catalogue filter itself, and the
  user-rules row is a trap: the CLI *accepts* it and really writes, which would
  silently stop the scriptlet and HTML rules in your own `user.txt` from being
  applied. That last one is refused before the command is ever run.

**A change takes effect at the next restart, and the dialog says so.** Measured
for this release: AdGuard reads the flag when the proxy starts and not again —
in both directions. Granting trust to a running proxy is inert until it
restarts, and **so is taking it back**, which means a list you have just
distrusted keeps running its scriptlets until then. The CLI reports none of
this, so a successful change raises *"Restart the proxy to apply this change"* —
the sentence the Protection and Advanced pages already use — while the proxy is
up. An earlier draft of the dialog promised trust "can be withdrawn at any
time"; it was written before anyone measured it, and it was wrong.

---

## 1.2.0 — 4 August 2026

### Start at login, as a switch

Asked for from the outside: an option to start with the session, writing a
`.desktop` file into `~/.config/autostart`, with a flag that keeps the main
window closed.

The flag was already there. `adguard-ui --background` has registered the tray
and presented no window since 1.0, and it is what the entry in
`data/autostart/` — installed by `packaging/tarball.sh --autostart` — has been
running at login all along. What was missing was a way to install that entry
without a terminal, so that is what this adds:

- **Start at login**, at the foot of the Advanced page. Switching it on writes
  `~/.config/autostart/io.github.dominik-najberg.AdGuardUI.desktop`; switching
  it off deletes it. The name is the one the packaging already installs, so the
  switch, the shipped entry and whatever a startup-applications editor lists are
  all one file — disable it out there and the switch reads off, and the row
  re-reads itself every time the window is focused.
- **The entry runs this binary's own path**, not the bare `adguard-ui` that the
  shipped example resolves against `$PATH`. A session manager's `$PATH` need not
  include `~/.local/bin`, where the per-user install puts things, and an entry
  it cannot resolve fails at login with nothing on screen to say so.
- **The row says when a background start would have nowhere to appear.** With no
  tray icon — GNOME without an AppIndicator extension — `--background` leaves
  the application unreachable and exits instead, which is the one place a tray
  that will not register is fatal. The window knows whether the tray registered,
  so the switch says so beside itself rather than leaving it for the journal.

- **It is reported on the Status page too**, as a read-only row at the foot that
  leads to the switch. That page answers *am I protected?* and owns no settings,
  so it reports and links rather than offering a second control — and the group
  it sits in says plainly that this is about the window and the tray icon, since
  a row reading "Start at login — No" on that page invites exactly one wrong
  conclusion.

No new flag: `--silent` and `--quiet` would have been synonyms for
`--background`, and one behaviour with three names is one more thing to keep in
step. This switch neither starts nor stops AdGuard's protection: what runs the
proxy at login is AdGuard's own arrangement, not this.

### The Annoyances group could not be switched on at all

Reported from the outside: the five `AdGuard …` annoyance filters could not be
enabled from the application, which showed *"Please read carefully before
enabling Annoyance filters"* and then never showed anything to read. The
workaround was to enable them in a terminal and accept there.

AdGuard's CLI gates that group behind an agreement typed at a prompt, and this
application runs it with stdin closed so that every prompt takes its default
([`docs/cli-contract.md`](docs/cli-contract.md) §7). That is right for every
other prompt the CLI has and wrong for this one, which does not take a default —
it refuses the work. Three things were wrong and all three are fixed:

- **The agreement is now shown and answered.** Switching on a list from the
  Annoyances group opens a dialog carrying AdGuard's own wording verbatim, and
  agreeing sends the answer through to the CLI. Declining leaves the switch off
  and nothing is run — the question comes *before* the command, because
  `filters add` subscribes to a list before refusing to enable it, so asking
  afterwards would have left the subscription behind.
- **A silent half-success is now reported.** `filters add` prints
  `Filter […] added` before it refuses, which the wrapper's success check
  accepted — so the first click on one of these lists really did subscribe to
  it, left it switched off, and said only *"Could not enable …"*.
- **The gate is eleven lists, not five.** Measuring the whole catalogue found
  `Fanboy's Annoyances`, `Web Annoyances Ultralist`, `Adblock Warning Removal
  List`, `EasyList Cookie List` and two more gated identically — while
  `CJX's Annoyances List`, which has the word in its title but sits in
  Language-specific, is not gated at all. The check is by catalogue group, and
  it is per-set: group 4 of the DNS catalogue is *Security*, and testing the
  number bare would have put a dialog about violating websites' terms of use in
  front of the DNS malware lists.

---

## 1.1.0 — 2 August 2026

Settings that existed in `proxy.yaml` and on no page, traffic capture, and
backup and restore. Ten slices of work, none of which changes anything 1.0.0
already did — which is why this is a minor release. "v2" in this project's
documentation is a scope word and not a version number
([`docs/architecture.md`](docs/architecture.md) §7).

### The settings that were in the file and not on a page

An enumeration taken on 2 August 2026 walked every leaf key of `proxy.yaml`
against every key the pages can actually reach — mechanically, so the two sides
could not drift the way a retyped list does. It found **80 keys in the file, 58
rendered somewhere, 22 not**. Seven of the 22 should stay unrendered and two
belonged to the traffic-capture work below, which left eleven rows worth
building; all eleven are here. **At this release 71 of the 80 keys are
rendered**, and `docs/architecture.md` §5 carries the enumeration and the reason
for each of the nine that are not.

- **HTTPS filtering** (Advanced) — five switches: EV-certificate sites, TLS 1.3,
  OCSP, Certificate Transparency and HTTP/3. One group description carries their
  shared dependency on HTTPS filtering being switched on, rather than five
  separate markings saying the same thing five times.
- **Browser compatibility** (DNS) — blocking Encrypted Client Hello, last on the
  page because `proxy.yaml`'s own comment says the common case is to leave it
  alone. Its subtitle covers three states, including that it does nothing at all
  while DNS filtering is off — a combination the CLI will happily create.
- **Privacy** (Protection) — the anonymous-statistics consent. **The first row
  this application ships that it cannot describe**: `proxy.yaml`'s comments, the
  CLI's help and the binary's own strings document nothing about what the key
  sends, so every state of the row says so rather than inventing a payload.
- **Diagnostics: response tagging** (Advanced) — the `X-Adguard-Filtered` and
  `X-Adguard-Rule` headers. They are added to **responses**, so the sites you
  visit never receive them; the row says which direction it is, because the
  intuitive reading is the wrong one.
- **Filtered ports** (Advanced) — the port list, directly above *Manual proxy
  ports* and worded to mirror it. The one row that checks the value before
  writing instead of letting the CLI word its own refusal, because this key's
  refusal recommends the very form it rejects.
- **Outgoing connections** (Advanced) — the outbound interface, in its own group
  after *Listen address* so the page reads incoming and then outgoing. It binds
  every outgoing connection rather than only outbound-proxy traffic, which is
  why it is not filed under *Outbound proxy*. Empty is a real setting here and
  means the system decides.
- **Automatic language filters** (Filters) — on the Filters page, above the
  catalogue it writes to, because a user who finds a filter switched on that
  they never switched on is looking at that page. Its subtitle is a measurement:
  the automatic add keys on whether a list is installed, so a list you switched
  off stays off, while a list you removed comes back switched on.

### Two things 1.0.0 listed as out of scope, now built

- **Traffic capture** (Advanced) — the HAR switch and its folder, in a group
  whose description is the feature: capture records response bodies, the files
  are world-readable, and a measured run produced 114 MB in six minutes, one
  file per run, with nothing pruning them. It ships switched off, which is what
  answers the "too heavy for an always-on UI" objection that kept it out of
  1.0.0. A leading `~` in the folder is expanded before the write; the CLI
  stores it literally.
- **Backup and restore**, in two halves. *Export settings* and *Restore
  settings* sit in their own group at the foot of Advanced, and *Export logs*
  sits beside the log level that decides what goes into it. Three of the strings
  exist to forbid an obvious assumption: a round trip **loses DNS filter choices
  and DNS user rules**, because only `proxy.yaml` is exported; a restore leaves
  the **licence and the certificate untouched**; and the logs bundle **includes
  your configuration and not your browsing record**. A chosen archive is
  identified before anything is offered, so a logs bundle is refused with an
  explanation rather than handed to the importer — which would accept it at exit
  0 and half-replace the install. Export asks for a folder rather than a
  filename, so there is no ambiguity about an existing path.
- **Restore from a backup at first run** is the second half, and it is offered
  in **every** branch of the assistant including the two that otherwise refuse
  to set anything up: importing settings is not licence-gated where seeding a
  configuration is, so a restore is reachable by exactly the user that screen
  turns away. It does not hand over the window silently the way a completed
  setup does — it ends on a screen naming what a backup cannot carry: the
  licence, the certificate while the restored configuration says HTTPS filtering
  is on, and the DNS selections.

### Known limits at 1.1.0

- **The activation success leg is still unmeasured**, unchanged from 1.0.0 and
  for the same reason: watching it needs a real account and spends a device slot
  ([`docs/handoff.md`](docs/handoff.md) §3 item 6).
- **A headless GUI run under a sandboxed data directory can stop a running
  proxy.** Measured on 2 August 2026 from the daemon's own log rather than
  inferred — three clean shutdowns, each within about a second of such a start.
  Six launches against the real data directory did not reproduce it, so this
  looks like a property of the test sandbox rather than of ordinary use, but
  which part of the GUI does it is still not established; recovery is
  `adguard-cli start`. This predates the release: it is the cause of outages two
  earlier sessions recorded as unexplained, and what is new is the measurement,
  not the behaviour ([`docs/handoff.md`](docs/handoff.md) §3 item 11).
- **Userscripts, live blocked-request stats and the `speed` benchmark remain out
  of scope**, each for a recorded reason (`docs/architecture.md` §7). HAR capture
  and import/export were on that list at 1.0.0 and have come off it.
- **A tray icon still needs an AppIndicator extension** — GNOME has no native
  tray. Without one the application prints a line to stderr and runs windowed.

## 1.0.0 — 1 August 2026

First release. Everything below has been in the tree for some time; what is new
on this date is that it is tagged, packaged and downloadable.

### The pages

- **Status** — runtime state, start / stop / restart, the proxy endpoints and the
  licence. Polled every 2 s while the window is up, every 10 s when only the tray
  is showing.
- **Protection** — the six protection modules, each one switch over one key in
  `proxy.yaml`.
- **Filters** — AdGuard's own catalogue read from its SQLite databases with
  localised names, plus custom lists installed by URL and removed behind a
  confirmation that names the list.
- **DNS** — the DNS filter catalogue, your own DNS rules, the three server
  settings, and the local DNS proxy's listen port as disabled / automatic /
  fixed.
- **Stealth** — the 26 tracking-protection settings behind Protection's stealth
  switch, including the nested anti-DPI section.
- **Advanced** — proxy mode, ports, listen address and authentication, outbound
  proxy, worker threads, log level and secure DNS filtering. A setting whose
  effect depends on another setting says so rather than appearing to work.
- **First-run assistant** — for a machine with no `proxy.yaml` at all: the licence
  check, one guarded `configure` to seed a configuration, four questions, and
  then the pages above.

### Around the pages

- **A tray icon** carrying start / stop and the six protection toggles, in the
  GUI process rather than a second executable — so a tray toggle and the switch
  on the Protection page are the same write and cannot disagree.
- **Licence activation**, user-driven: `activate` hands back a link, and a
  *finish activation* button re-runs it. Never polled.
- **External edits reconcile live.** A monitor on `proxy.yaml` repaints the
  table-driven pages when the file moves, without churning on the application's
  own CLI traffic, and raises a toast only when a row you can actually see moved.
- **`--background`** registers the tray and presents no window, which is what the
  autostart entry runs at login. A second launch activates the running copy
  rather than starting a rival writer.

### The three prerequisites it detects and will not perform

The certificate that HTTPS filtering signs with, AdGuard's root helper, and the
browser-integration manifests are each detected, named, and paired with
**AdGuard's own command** and a copy button. All three re-read themselves when
the window regains focus. This application ships no privileged component: no
`sudo`, no `pkexec`, no setuid bit set on anything (`docs/architecture.md` §6).

### Packaging and distribution

- `make package` builds a `.deb` and a tarball for `~/.local`; neither build step
  needs root, and only `make install` asks for a password.
- The `.deb`'s `Depends:` is derived by `dpkg-shlibdeps` rather than written
  down, which is what keeps it installable on Ubuntu 24.04 through 26.04 rather
  than only on the machine that built it.
- Tagging `v1.0.0` builds both packages in an `ubuntu:26.04` container and
  attaches them, with checksums, to the GitHub release
  ([`.github/workflows/release.yml`](.github/workflows/release.yml)).

### Known limits at 1.0.0

- **The activation success leg is unmeasured.** Everything up to the browser
  log-in is proven, including against a real unlicensed install; what nobody has
  watched is the leg after a genuine log-in, because it needs a real account and
  spends a device slot (`docs/handoff.md` §3 item 6).
- **Userscripts, live blocked-request stats, HAR capture, the `speed` benchmark
  and import/export are out of scope**, each for a recorded reason
  (`docs/architecture.md` §7).
- **A tray icon needs an AppIndicator extension** — GNOME has no native tray.
  Without one the application prints a line to stderr and runs windowed.
