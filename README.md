# Bark

<img src="https://wx3.sinaimg.cn/mw690/0060lm7Tly1g0nfnjjxbbj30sg0sg757.jpg" width=200px height=200px />

[Bark](https://github.com/Finb/Bark) is an iOS App which allows you to push customed notifications to your iPhone.

## Installation

### For Docker User

![Docker Automated build](https://img.shields.io/docker/automated/finab/bark-server.svg) ![Image Size](https://img.shields.io/docker/image-size/finab/bark-server?sort=date) ![License](https://img.shields.io/github/license/finb/bark-server)

The docker image is already available, you can use the following command to run the bark server:

``` sh
docker run -dt --name bark -p 8080:8080 -v `pwd`/bark-data:/data finab/bark-server
```

You can also use the GitHub Container Registry image:

``` sh
docker run -dt --name bark -p 8080:8080 -v `pwd`/bark-data:/data ghcr.io/finb/bark-server
```

If you use the docker-compose tool, you can copy docker-copose.yaml under this project to any directory and run it:

``` sh
mkdir bark-server && cd bark-server
curl -sL https://github.com/Finb/bark-server/raw/master/deploy/docker-compose.yaml > docker-compose.yaml
docker compose up -d
```

### For General User 

- 1、Download precompiled binaries from the [releases](https://github.com/Finb/bark-server/releases) page
- 2、Add executable permissions to the bark-server binary: `chmod +x bark-server`
- 3、Start bark-server: `./bark-server --addr 0.0.0.0:8080 --data ./bark-data`
- 4、Test the server: `curl localhost:8080/ping`

**Note: Bark-server uses the `/data` directory to store data by default. Make sure that bark-server has permission to write to the `/data` directory, otherwise use the `-d` option to change the directory.**

### For Developer

Developers can compile this project by themselves, and the dependencies required for compilation:

- Golang 1.18+
- Go Mod Enabled(env `GO111MODULE=on`)
- Go Mod Proxy Enabled(env `GOPROXY=https://goproxy.cn`)
- [go-task](https://taskfile.dev/installation/) Installed

Run the following command to compile this project:

```sh
# Cross compile all platforms
task

# Compile the specified platform (please refer to Taskfile.yaml)
task linux_amd64
task linux_amd64_v3
```

**Note: The linux amd64 v3 architecture was added in go 1.18, see [https://github.com/golang/go/wiki/MinimumRequirements#amd64](https://github.com/golang/go/wiki/MinimumRequirements#amd64)**

### Use MySQL instead of Bbolt

Just run the server with `-dsn=user:pass@tcp(mysql_host)/bark`, it will use MySQL instead of file database Bbolt

## macOS clients

The same bark-server process can register a community native macOS client and deliver APNs to it, alongside the official iOS and watchOS apps. iOS and watchOS keep using the built-in official APNs key, key ID, team ID, and topics. macOS uses a second key and topic that you supply when you deploy. Those values are not taken from the official credentials.

If the macOS settings are missing, incomplete, or invalid, iOS and watchOS registration and delivery stay as they are. `device_type` `macos` is refused, and a later push to a device stored as `macos` is refused. The server does not fall back to the official iOS key or topic.

### Settings

Provide every field. Use environment variables, a local JSON file, or both. A set environment variable overrides the same field from the JSON file. When both a key file and an inline PEM are set, the key file is used.

| Environment variable | JSON field | Required | Description |
| --- | --- | --- | --- |
| `BARK_MACOS_APNS_KEY_FILE` | `key_file` | One of key file or PEM | Path to the Apple auth key (`.p8`) |
| `BARK_MACOS_APNS_KEY` | `key` | One of key file or PEM | PKCS#8 PEM contents of that key. Do not commit this |
| `BARK_MACOS_APNS_KEY_ID` | `key_id` | Yes | Key ID for the `.p8` |
| `BARK_MACOS_APNS_TEAM_ID` | `team_id` | Yes | Apple Developer Team ID |
| `BARK_MACOS_APNS_TOPIC` | `topic` | Yes | APNs topic (the macOS app bundle id) |

`BARK_MACOS_APNS_CONFIG` is an optional path to the JSON file. When it is unset, bark-server reads `macos-apns.json` from the working directory if that file exists. A path that is set but cannot be read disables macOS delivery only. Copy the templates and replace the placeholders on the machine that runs the server. Do not commit the filled-in files or the `.p8`.

```sh
cp macos-apns.example.json macos-apns.json
cp .env.macos.example .env.macos
```

`macos-apns.json` and `.env.macos` are gitignored. `.env.macos` is a list of variables to export (`set -a && source .env.macos && set +a`). The process reads the environment and the JSON file. It does not load `.env.macos` on its own.

```json
{
  "key_file": "/path/to/AuthKey_XXXXXXXXXX.p8",
  "key_id": "YOUR_KEY_ID",
  "team_id": "YOUR_TEAM_ID",
  "topic": "me.example.YourMacApp"
}
```

The same variables can be passed to a container. Mount the `.p8` at runtime. Do not bake the key, team id, key id, or topic into an image.

```sh
docker run -dt --name bark -p 8080:8080 \
  -v "$(pwd)/bark-data:/data" \
  -v "/path/to/AuthKey_XXXXXXXXXX.p8:/run/secrets/macos-apns.p8:ro" \
  -e BARK_MACOS_APNS_KEY_FILE=/run/secrets/macos-apns.p8 \
  -e BARK_MACOS_APNS_KEY_ID=YOUR_KEY_ID \
  -e BARK_MACOS_APNS_TEAM_ID=YOUR_TEAM_ID \
  -e BARK_MACOS_APNS_TOPIC=me.example.YourMacApp \
  finab/bark-server
```

### Register

`device_type` accepts `ios` (the default when the field is omitted), `watchos`, and `macos`.

```sh
curl -X POST "http://127.0.0.1:8080/register" \
  -H 'Content-Type: application/json' \
  -d '{"device_token":"<apns device token>","device_type":"macos"}'
```

When macOS APNs is not configured, this returns HTTP 503 and does not save the device. Pushes do not take a device type. The type stored at registration selects the client, so a Mac is sent with the macOS APNs client and `BARK_MACOS_APNS_TOPIC`. If that configuration is missing or invalid at push time, the push returns HTTP 500 with the macOS configuration error. The device is left registered, and the official iOS key is not used.

## Others

* [API_V2.md](docs/API_V2.md).
* [MCP.md](docs/MCP.md).

