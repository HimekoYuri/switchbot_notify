# switchbot_notify

this is a switch bot event to notify discord.

# requirements

- AWS Lambda
- AWS Lambda HTTP Stream
- discord server WEB Hook URL
- Switch bot API key

# definition

- Switchbot API get to WebHook
  - AWS Lambda launch
- Send to WebHook discord notify
  - schedule launch on Lambda is Switchbot temperature and humidity notify.
  - Lock status change by notify.

# reference

[Zenn 7oh](https://zenn.dev/7oh/scraps/c540b175727f28)様

[Qiita narikakun](https://qiita.com/narikakun/items/4868c0bef27)様

[Zenn Tanny](https://zenn.dev/tanny/articles/e03e28d1bbd37b)様

[yamamanx](https://www.yamamanx.com/lambda-function-update-environment/)様

# 注意：構築し直したときは、鍵の施錠位置を登録し直す

SwitchBotの鍵（スマートロック）を登録している場合、この仕組みを構築し直したときや、SwitchBotアプリで機器を登録し直したときは、**鍵の施錠位置の登録し直しが必要です。** 登録し直さないと、鍵の開け閉めがAWSに届かず、Discordに通知されないことがあります。

1. SwitchBotアプリで鍵の設定を開き、施錠位置を登録し直す（鍵が複数あるときは、すべての鍵で行う）
2. 実際に鍵がかかることを確かめる
3. 鍵を1回開け閉めし、Discordに通知が届くことを確かめる

Webhookの登録URLは変えなくて大丈夫です。

# Use this program manual

Please check this [blog site page](https://kohaku-kageroh.hatenablog.com/entry/20241209/1733746235).

but, all Japanse only excuse.
