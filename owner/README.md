# hubvik/owner

A small screen and ready-made alerts for `hubvik/enforce`. The owner sees what was blocked, can undo it with one button, and gets a short summary each week. It comes with `npm install hubvik`. It is a prototype.

```js
const { createOwner, phoneChannel, emailChannel } = require('hubvik/owner');

const owner = createOwner({
  password: process.env.HUBVIK_PASSWORD, // at least 12 characters
  channels: [
    phoneChannel({ url: 'https://ntfy.sh/a-long-secret-topic' }),
    emailChannel({
      host: 'smtp.example.com',
      user: 'me@example.com',
      password: process.env.MAIL_PASSWORD,
      from: 'me@example.com',
      to: 'me@example.com',
    }),
  ],
});
const enforcer = createEnforcer({ onNotify: owner.notify, onAudit: owner.record });
owner.attach(enforcer, { learner, fence, nameOf }); // learner, fence, and nameOf are optional
setInterval(() => owner.tick(), 30_000); // weekly summary and quiet hours
await owner.listen(); // http://127.0.0.1:8787
```

To see it now: `node examples/10-owner.js --open`.

## Alerts

| Channel          | What you need                                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------------------------- |
| `phoneChannel`   | The free ntfy app, subscribed to the same topic. Anyone who knows a public topic can read it, so make it long |
| `emailChannel`   | A mail account that allows SMTP on port 465. Many providers need an app password                              |
| `webhookChannel` | An `https://` address that accepts JSON with a `text` field                                                   |

Each alert is tried 4 times. If it still fails, the screen says so, and `owner.problems()` has the reason. Press **Send a test alert** on the screen before you rely on them.

Quiet hours: `quiet: { from: 22, to: 7 }`. Only urgent alerts are sent then. The others arrive together afterwards.

Fewer messages: with `joinMs: 600_000`, calm messages that follow another one about the same device wait up to 10 minutes and arrive as one. It needs `owner.tick()` from a timer. Urgent alerts never wait.

## What to do first

The top of the screen lists at most 3 things, the most important first. `owner.next()` returns the same list. The order is fixed: hubvik itself must work, then attacks, then questions, then small signs. The advice on a device's page is general. It is not a diagnosis.

## Family

```js
createOwner({
  password,
  people: [
    { name: 'kim', password: kimsPassword, role: 'helper' },
    { name: 'grandpa', password: grandpasPassword, role: 'viewer' },
  ],
});
```

| Role     | May do                                                                                        |
| -------- | --------------------------------------------------------------------------------------------- |
| `owner`  | Everything                                                                                    |
| `helper` | Undo a block, answer "was this right", reject a block, refuse a new device, send a test alert |
| `viewer` | Look                                                                                          |

Everyone types only a password, so each person needs a different one. At most 16 people.

## Encrypted connection

```js
const { createCertificate } = require('hubvik/owner');

const { key, cert, fingerprint } = createCertificate({ hosts: ['192.168.1.1'] });
await owner.listen({ host: '0.0.0.0', hosts: ['192.168.1.1'], tls: { key, cert } });
```

Create it once and store both parts. Keep `key` private. The browser shows a warning the first time, because no company signed this certificate. Compare the fingerprint in the warning with `fingerprint` before you accept. It is valid for 397 days, then make a new one.

## After a restart

Store `owner.checkpoint()` and load it with `owner.restore()`. It holds the messages, the history of each device, and alerts that wait. Keep it private.

## Safety

- Only this computer can open the screen by default. To open it from a phone at home, pass `host: '0.0.0.0'` and `hosts: ['192.168.1.1']`, the address you type.
- **Without `tls` the connection is not encrypted**, and others on your network could read the password. With or without it, do not open the screen to the internet. Use a VPN for that.
- 5 wrong passwords lock that address out for 15 minutes. A session ends after 12 hours.
- The page runs no script, and other websites cannot press its buttons.
- Keep passwords in the environment or a private file, not in code.
