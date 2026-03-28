# Push Notifications

gittogether can send push notifications when new messages arrive using [ntfy.sh](https://ntfy.sh), a free notification service.

## Setup

1. Choose a unique topic name for your server (e.g. `gittogether-myserver-abc123`)

2. Subscribe to it on your devices:
   - **Phone**: Install the [ntfy app](https://ntfy.sh) and subscribe to your topic
   - **Desktop**: Open `https://ntfy.sh/your-topic-name` in a browser
   - **CLI**: `curl -s ntfy.sh/your-topic-name/json`

3. Add the topic as a GitHub Actions secret:
   - Go to your server repo → Settings → Secrets and variables → Actions
   - Add a new secret: `NTFY_TOPIC` = your topic name

4. The included GitHub Action (`.github/workflows/notify.yml`) will automatically send notifications when new messages are pushed.

## How it works

When a message is committed and pushed, the GitHub Action detects the `[gt] msg:` commit prefix, extracts the channel name, and sends a notification to your ntfy topic. All server members who subscribe to the topic will receive the notification.

## Privacy note

Notifications only contain the channel name and "new message" — not the message content. The message content remains encrypted in the git repository.

## Alternatives

You can replace ntfy.sh with any webhook-compatible service:
- Slack incoming webhooks
- Discord webhooks
- Pushover
- Telegram bots
- Custom webhook endpoints

Edit `.github/workflows/notify.yml` to point to your preferred service.
