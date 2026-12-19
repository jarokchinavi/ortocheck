# Phone alerts

Orto can send a short alert to your phone or computer when it needs you. It is free: no app
store, no account with anyone, no text messages. It uses the alerts your browser already has
(called "Web Push").

## What you get an alert for

| Something happens | The alert says |
|---|---|
| An action waits for your Yes or No | "1 action waits for your Yes or No." (or "3 actions wait for your Yes or No.") |
| You saved a higher money limit | "You saved a higher money limit. It starts in 24 hours; you can cancel it." |
| You added a trusted email address | "You saved a new trusted email address. It starts in 24 hours; you can cancel it." |
| You asked to switch a product off (Link check, Sensitive-data warning or Warning words) | "You asked to switch a product off. It is switched off in 24 hours; you can cancel it." |
| You asked to switch a warning word off | "You asked to switch a warning word off. It is switched off in 24 hours; you can cancel it." |
| A new device logs in to your dashboard | "A new device logged in to your Orto dashboard. Not you? Change your password." |
| The monthly report could not be emailed | "The monthly Orto report could not be emailed." |

That is all an alert ever says. **No customer names, no messages, no links, no amounts.**
Each waiting thing gets its own alert, once, and it stays until that thing is finished or you swipe it away (then a short quiet note replaces it). At most 5 alerts show one by one; any more waiting things are counted in one alert ("3 more actions wait for your Yes or No.") that updates its number and goes away when they are finished. One-off alerts (a new device, a reset, a test) are sent at most once a minute per kind.

Tapping an alert opens your dashboard. If you are logged out, you see the login page. An
alert never says yes or no to anything: you still decide on the dashboard, with "Are you
sure?".

## Turn alerts on

1. Log in to the dashboard on the phone or computer that should get the alerts.
2. Open **Settings**, then **Alerts on this device**, and press **Turn on alerts on this
   device**.
3. Answer "Are you sure?" with your password and a code from your authenticator app.
4. Press **Turn on alerts** and allow alerts when the browser asks.
5. A test alert arrives: "Alerts are on for this device."

**iPhone and iPad:** alerts only work for web apps on the home screen. In Safari, open your
dashboard, tap **Share**, then **Add to Home Screen**. Open Orto from the home screen, log
in, and turn alerts on there.

**Android, Windows, Mac, Linux:** Chrome, Edge, Firefox and Safari all work. You can also add
the dashboard to your home screen or desktop; it opens like an app.

## Turn alerts off

On **Settings**, under **Alerts on this device**, every device is listed with the date it was
added. Press **Remove** next to a device and answer "Are you sure?". You can also block
alerts for the site in the browser; Orto then forgets that device by itself the next time it
tries to send.

At most 10 devices can get alerts.

## Good to know

- **Your keys stay with you.** Orto makes its own key pair on your server the first time it
  starts (in `orto_alerts.db`, next to the logbook; the key file is readable by the Orto user
  only). Each alert is encrypted so only your device can read it. The push service of your
  browser (Google, Mozilla, Apple or Microsoft) only passes on locked bytes.
- **Only known push services.** Orto sends alerts only over https to the push services of
  Google, Mozilla, Apple and Microsoft. A browser that names any other address is refused.
  Orto never follows a redirect and gives up after 5 seconds.
- **Alerts never get in the way.** Alerts are sent in the background. If one cannot be sent
  (no internet, the push service is down), the action is decided exactly as without alerts:
  nothing is blocked or allowed because of an alert. Orto writes a warning in its log.
- **Not the only way.** An alert can be late or lost (phone off, battery saver). The
  "Waiting for you" page on the dashboard always shows what waits.
- **The only script.** The dashboard has no JavaScript, except one small file that Orto
  serves itself: it shows the alert, opens the dashboard when you tap it, and on the
  "Alerts on this device" page asks the browser to turn alerts on. Every other page keeps
  the strict rule that no script runs.

## For the person who runs Orto

Alerts are on by default; each device still has to opt in. In the config:

```yaml
dashboard:
  alerts: true          # false hides "Alerts on this device"
  site_url: https://orto.example.test
  push_contact: mailto:it@example.test   # optional
```

Push services may ask for a contact address for the sender of the alerts. Orto uses
`push_contact`, else `site_url`, else a placeholder. It never uses the dashboard owner's
email address. The server needs to reach the push services over https (port 443):
`fcm.googleapis.com`, `*.push.services.mozilla.com`, `*.push.apple.com`,
`*.notify.windows.com`.

To start the alerts fresh on purpose (every device must turn alerts on again):
stop Orto and run `python -m orto reset-store alerts --yes-i-am-sure`.
