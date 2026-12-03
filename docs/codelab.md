# Trace a Pi 4 camera startup

A teammate asks whether the sensor program and its configuration are in the proposed system partition. Follow one startup command through two published QNX source fragments, then test how much you can still prove with one fragment missing.

Allow about 10 minutes. Use Windows PowerShell or PowerShell 7, Python 3.10 or newer available as python, and the extracted IFS Trace source directory. The lab runs offline on your host.

## Prepare the source set

Extract the ZIP. Open PowerShell in a separate, empty writable folder. Keep that shell open for all five steps. When prompted, paste the path of the extracted folder containing <code>ifstrace.py</code>, without surrounding quotes.

```powershell
$kit = Read-Host 'Extracted kit folder'
$cli = Join-Path $kit 'ifstrace.py'
$u = "$kit/evidence/qnx-cti-upgrade/upstream/8.0.3r1/snippets"
$common = "$u/common/system_files.custom.camera_demo"
$board = "$u/rpi4/system_files.custom.camera_demo.rpi4"
$start = "$u/rpi4/post_start.~30.sensor_framework"
(Get-Item -LiteralPath $cli,$common,$board,$start).Count
```

<strong>Check</strong> · Can the shell see the tool and all three source files?

<details><summary>Expected output</summary><pre class="output">4</pre><p>If a file is missing, check the extracted kit path before continuing.</p></details>

## Read the startup operand

The Pi 4 CTI 8.0.3r1 startup snippet contains several camera examples. Inspect physical line 29. PowerShell indexes the first line at zero.

```powershell
(Get-Content -LiteralPath $start)[28].Trim()
```

<strong>Observe</strong> · Which argument names the input config? Which part of that path is the partition mountpoint?

<details><summary>Compare the published command</summary><pre class="output">sensor -U 521:521 -b external -r /data/share/sensor -c /system/etc/config/sensor/sensor_demo.conf</pre><p>The argument after <code>-c</code> is the config. With the partition mounted at <code>/system</code>, look for <code>etc/config/sensor/sensor_demo.conf</code> inside it. The executable token is just <code>sensor</code>. For this review, the team explicitly requires a regular file at <code>/bin/sensor</code> relative to the partition root.</p></details>

## Trace both files

Pass the startup line, option and mountpoint to the CLI. Keep the two declaration fragments separate so their original line numbers survive. The two arrays below hold ordinary CLI arguments; PowerShell expands them at the call site.

```powershell
$app = '--app-config', $start, '29', 'sensor:-c', '/system'
$need = '--require-file', '/bin/sensor', '--require-app-config-evidence'
$r = python -B $cli partition $common $board @app @need --json --html camera.html |
    ConvertFrom-Json
$LASTEXITCODE
$refs = $r.app_config.refs + $r.partition_files_verified[0].refs
$refs | ForEach-Object { '{0}:{1}' -f (Split-Path $_.file -Leaf), $_.line }
```

<strong>Observe</strong> · Which file declares the config? Which declares the program? Open <code>camera.html</code> in your working folder and expand all three references.

<details><summary>Check your evidence chain</summary><pre class="output">0
post_start.~30.sensor_framework:29
system_files.custom.camera_demo.rpi4:58
system_files.custom.camera_demo:2</pre><p>Board line 58 maps the config into the partition. Common line 2 declares the program. Startup line 29 connects the consumer to the config. Exit 0 verifies the two selected declaration requirements.</p></details>

## Omit the common fragment

Keep the same startup and requirements. Leave <code>$common</code> out of the command. This changes your evidence set without editing an upstream file.

```powershell
$r = python -B $cli partition $board @app @need --json | ConvertFrom-Json
$LASTEXITCODE
$r.app_config.code
$r.findings.code
```

<strong>Predict before running</strong> · If the job stops, is the config missing, the program unaccounted for, or both?

<details><summary>Interpret the result</summary><pre class="output">1
APP_CONFIG_DECLARED
PARTITION_FILE_MISSING</pre><p>The board fragment still supplies the config. This input set cannot account for the required program. Restoring the common fragment restores its declaration evidence. The omission does not establish that a shipped image lost the binary.</p></details>

## Try the USB case yourself

A reviewer points to line 20 and says the USB camera config is selected. Can you prove the file is declared? Can you prove this line selects it? Write down both predictions before running the strict check.

```powershell
(Get-Content -LiteralPath $start)[19].Trim()
$usb = '/etc/config/sensor/usb_camera.conf'
$app[2] = '20'
$need[1] = $usb
$r = python -B $cli partition $common $board @app @need --json | ConvertFrom-Json
$LASTEXITCODE
$r.app_config.code
$r.partition_files_verified[0].refs.line
```

<strong>Your handoff</strong> · Write one sentence that explains all three output lines. Identify the character in the startup source that matters. What further evidence would it take to claim that the USB camera actually started?

<details><summary>Self-check after you have an answer</summary><pre class="output">#sensor -U 521:521 -r /data/share/sensor -c /system/etc/config/sensor/usb_camera.conf
3
APP_CONFIG_UNKNOWN
60</pre><p>Your explanation should distinguish the declaration on board line 60 from the commented example on startup line 20. The strict job needs a verified command operand. To investigate runtime behavior, inspect the assembled image from a licensed SDK build and observe the selected startup branch, process and sensor output on the target.</p></details>

## Sources and scope

Compare the three upstream lines after the exercise. <a href="https://gitlab.com/qnx/custom-target-image-builds/raspberry-pi-4-qnx-8.0/-/blob/c0c2e0cee6ee640b8535ed04923510121fb8472b/snippets/rpi4/post_start.~30.sensor_framework#L29">Startup operand</a> · <a href="https://gitlab.com/qnx/custom-target-image-builds/raspberry-pi-4-qnx-8.0/-/blob/c0c2e0cee6ee640b8535ed04923510121fb8472b/snippets/rpi4/system_files.custom.camera_demo.rpi4#L58">Board declaration</a> · <a href="https://gitlab.com/qnx/custom-target-image-builds/raspberry-pi-4-qnx-8.0/-/blob/c0c2e0cee6ee640b8535ed04923510121fb8472b/snippets/common/system_files.custom.camera_demo#L2">Common declaration</a>

The lab uses the QNX-maintained Raspberry Pi 4 Custom Target Image, CTI 8.0.3r1, commit <code>c0c2e0cee6ee640b8535ed04923510121fb8472b</code>. QNX stages the fragments before image generation. The review checks explicit source declarations. It cannot establish the final image contents, runtime executable search path, permissions or hardware behavior. <a href="https://gitlab.com/qnx/custom-target-image-builds/raspberry-pi-4-qnx-8.0/-/blob/c0c2e0cee6ee640b8535ed04923510121fb8472b/snippets/README.md">Upstream assembly rules</a> · <a href="https://gitlab.com/qnx/custom-target-image-builds/raspberry-pi-4-qnx-8.0/-/blob/c0c2e0cee6ee640b8535ed04923510121fb8472b/LICENSE">Source license (Apache 2.0)</a>

The original lesson follows the step navigation and prerequisite conventions in the Google Codelabs formatting guide. <a href="https://github.com/googlecodelabs/tools/blob/873fe39d02dcbd43005a5c44f6310595d6d9aa3e/FORMAT-GUIDE.md">Pinned format reference</a> · <a href="https://github.com/googlecodelabs/tools/blob/873fe39d02dcbd43005a5c44f6310595d6d9aa3e/LICENSE">Repository license (Apache 2.0)</a>
