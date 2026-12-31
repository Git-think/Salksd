<?php
declare(strict_types=1);
require_once __DIR__ . '/php-runtime.php';

// Embedded in both distributed scripts. This file contains no account secrets.
ini_set('display_errors', '0');
umask(0077);
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
header('Vary: Accept, User-Agent, Sec-Fetch-Mode');
class PanelError extends RuntimeException {}

function field(array $values, string $key): string {
    return isset($values[$key]) && is_string($values[$key]) ? $values[$key] : '';
}
function website_domain(string $domain): bool {
    return strlen($domain)<=253 && preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/D',$domain)===1;
}
function read_json(string $path): ?array {
    try { $value = json_decode(stored_decode((string)@file_get_contents($path)), true); }
    catch (Throwable $e) { return null; }
    return is_array($value) ? $value : null;
}
function write_json(string $path, array $value): void {
    $temp = tempnam(dirname($path), '.write-');
    if ($temp === false) { throw new RuntimeException('storage'); }
    try {
        $json = json_encode($value, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        if (in_array(basename($path), ['panel.json','bundle.json','request.json','running.json','rules-settings.json'], true) ||
            basename(dirname($path)) === 'panel-backups') { $json = stored_encode($json); }
        if (file_put_contents($temp, $json) !== strlen($json) || !chmod($temp, 0600) || !rename($temp, $path)) {
            throw new RuntimeException('storage');
        }
    } finally {
        if (is_file($temp)) { @unlink($temp); }
    }
}
function stop_request(int $code, string $message = ''): void {
    http_response_code($code);
    header('Content-Type: text/plain; charset=utf-8');
    echo $message;
    exit;
}
function cover(): void {
    http_response_code(200);
    header('Content-Type: text/html; charset=utf-8');
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'HEAD') { readfile(__DIR__ . '/index.html'); }
    exit;
}
function proxy_format(string $agent): ?string {
    // Identification controls presentation only; secrets and revocation enforce access.
    if (preg_match('/nekobox|nekoray|sing-box|\bSFM\b|\bSFI\b|\bSFA\b|karing|hiddify/i', $agent)) { return 'p08'; }
    if (preg_match('/clash|mihomo/i', $agent)) { return 'p09'; }
    if (preg_match('/v2rayn|v2rayng|shadowrocket|streisand|loon|happ|v2box/i', $agent)) { return 'p07'; }
    return null;
}
function h(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
function settings(string $directory): array {
    $value = read_json($directory . '/panel.json');
    if ($value === null || !isset($value['password_hash'], $value['revision']) ||
        !is_string($value['password_hash']) || !is_string($value['revision']) ||
        !preg_match('/^[a-f0-9]{64}$/D', $value['revision'])) {
        stop_request(503, '面板设置无法读取；为保留密码保护，已停止访问。');
    }
    return $value;
}
function authorised(array $settings, bool $strong): bool {
    if ($settings['password_hash'] === '' && $strong) { return true; }
    return is_string($_SESSION['auth_revision'] ?? null) &&
        hash_equals($settings['revision'], $_SESSION['auth_revision']) &&
        (int)($_SESSION['auth_until'] ?? 0) > time();
}
function redirect_panel(string $path, string $message): void {
    $_SESSION['notice'] = $message;
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
    header('Location: ' . $path, true, 303);
    exit;
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path = (string)parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
if (!preg_match('~^/(?:manage/)?([A-Za-z0-9_-]{8,64})(?:/([cbsn]))?$~D', $path, $match)) { cover(); }
if (!in_array(strtolower((string)($_SERVER['HTTPS'] ?? '')), ['on', '1'], true)) { cover(); }
$directory = __DIR__ . '/.salksd-data';
$bundle = read_json($directory . '/bundle.json');
if ($bundle === null) { cover(); }
$token = $match[1];
$format = str_starts_with($path, '/manage/') ? 'manage' : 'auto';
$strong = strlen($token) === 64 && hash_equals($bundle['token_hash'] ?? '', hash('sha256', $token));
$agent = (string)($_SERVER['HTTP_USER_AGENT'] ?? '');
$clientFormat = proxy_format($agent);
$formats = ['c'=>'p09', 'b'=>'p07', 's'=>'p08', 'n'=>'p08'];
$suffix = $match[2] ?? '';
$requested = field($_GET, 'f');
if (($requested !== '' && !isset($formats[$requested])) || ($suffix !== '' && $requested !== '' && $suffix !== $requested) ||
    ($format === 'manage' && ($suffix !== '' || $requested !== '' || field($_GET, 'a') !== ''))) { cover(); }
$forced = $formats[$suffix !== '' ? $suffix : $requested] ?? null;
$content = $bundle['content'] ?? [];
if (!$strong) {
    $share = $bundle['shares'][hash('sha256', $token)] ?? null;
    if ($format !== 'auto' || $clientFormat === null || !in_array($method, ['GET','HEAD'], true) ||
        !is_array($share) || (int)($share['expires_at'] ?? 0) <= time()) { cover(); }
    $content = $share['content'] ?? [];
    header('Subscription-Userinfo: expire=' . (int)$share['expires_at']);
}
if (!in_array($method, ['GET', 'HEAD', 'POST'], true)) { cover(); }
$browser = stripos((string)($_SERVER['HTTP_ACCEPT'] ?? ''), 'text/html') !== false &&
    stripos($agent, 'Mozilla') !== false &&
    !preg_match('/v2ray|nekobox|nekoray|mihomo|clash|sing-box|shadowrocket|karing|loon|streisand/i', $agent);
$panel = $strong && ($format === 'manage' || $method === 'POST' || ($browser && $forced === null && field($_GET, 'raw') !== '1'));
if (!$panel) {
    $name = $forced ?? $clientFormat ?? 'p07';
    if (!isset($content[$name])) { cover(); }
    $response = $content[$name];
    if ($name === 'p07' && preg_match('/v2rayng|shadowrocket|streisand|loon|happ|v2box/i', $agent)) {
        // These readers must not receive v2rayN's PEM-only internal DTO links.
        // Keep the explicitly labelled legacy nodes; never relabel them as verified.
        $lines=explode("\n", (string)base64_decode($response, true));
        $ng=stripos($agent,'v2rayng')!==false;
        $lines=array_values(array_filter($lines,static fn($line)=>preg_match($ng ? '~^(vless|hysteria2)://~' : '~^(vless|tuic|hysteria2)://~',$line)===1));
        $response=base64_encode(implode("\n",$lines)."\n");
        header('X-Subscription-Compatibility: legacy-uris');
    }
    if (field($_GET, 'a') !== '') {
        if ($name !== 'p09') { stop_request(400, '临时规则模板仅适用于 c 格式。'); }
        try {
            $address=field($_GET,'a');
            if (!preg_match('/^[A-Za-z0-9_-]{1,2732}$/D',$address)) { throw new RuntimeException('a 参数须为模板 HTTPS 地址的 Base64URL 编码。'); }
            $url=base64_decode(strtr($address,'-_','+/'),true);
            if ($url===false) { throw new RuntimeException('模板地址编码无效。'); } acl_url($url);
            $response=json_encode(acl_cached_compile($directory.'/templates',$url,json_decode($response,true,512,JSON_THROW_ON_ERROR)),JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR);
        } catch (Throwable $e) { stop_request(422,'临时模板无法应用；默认模板未改变。'.$e->getMessage()); }
    }
    $rulesStatus=acl_status($bundle['rules'] ?? [],$directory.'/rules-state.json');
    if (($bundle['rules']['mode'] ?? '')==='url' && field($_GET,'a')==='') {
        try {
            $compiled=acl_subscription($bundle['rules'],json_decode($content['p09'],true,512,JSON_THROW_ON_ERROR),$directory,$rulesStatus);
            if ($name==='p09') { $response=json_encode($compiled,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR); }
        } catch (Throwable $e) { stop_request(422,'默认链接模板无法更新；已保存的设置未改变。'.$e->getMessage()); }
    }
    if ($rulesStatus!==null) {
        header('X-Subscription-Rules-Status: '.($rulesStatus['status']==='stale'?'cached-fallback':'ok'));
        header('X-Subscription-Rules-Updated: '.(int)$rulesStatus['updated_at']);
    }
    $wakeStatus=$method==='GET' ? subscription_wake($bundle,$directory) : subscription_wake_status($directory);
    if ($wakeStatus!==null) { header('X-Subscription-Core-Status: '.$wakeStatus['status']); }
    $response=subscription_notice($response,$name,subscription_notices($rulesStatus,$wakeStatus));
    header('Content-Type: ' . ($name === 'p08' ? 'application/json' : 'text/plain') . '; charset=utf-8');
    if ($method !== 'HEAD') { echo $response; }
    exit;
}
if ($method === 'HEAD') { header('Content-Type: text/html; charset=utf-8'); exit; }

$nonce = base64_encode(random_bytes(18));
header("Content-Security-Policy: default-src 'none'; style-src 'nonce-$nonce'; script-src 'nonce-$nonce'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.gc_maxlifetime', '1800');
session_name('SALKSDPANEL');
session_save_path($directory . '/sessions');
session_set_save_handler(new StoredSessions(), true);
session_set_cookie_params(['lifetime'=>0, 'path'=>'/', 'secure'=>true, 'httponly'=>true, 'samesite'=>'Strict']);
if (!session_start()) { stop_request(503); }
if (!is_string($_SESSION['csrf'] ?? null)) { $_SESSION['csrf'] = bin2hex(random_bytes(32)); }
$config = settings($directory);
$access = authorised($config, $strong);
$panelPath = $format === 'manage' ? '/manage/' . $token : '/' . rawurlencode($token);

if ($method === 'POST') {
    if ((int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 1048576) { stop_request(413); }
    if (!hash_equals($_SESSION['csrf'], field($_POST, 'csrf'))) { stop_request(403, '页面已过期，请刷新后重试。'); }
    if (strtolower((string)($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '')) === 'cross-site') { stop_request(403); }
    // Serialize settings changes and logins. Never send passwords to a shell.
    $lock = @fopen($directory . '/panel.lock', 'c');
    if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) { stop_request(409, '另一项操作正在提交，请稍后重试。'); }
    try {
        $config = settings($directory);
        $access = authorised($config, $strong);
        $action = field($_POST, 'action');
        if ($action === 'login') {
            $rate = read_json($directory . '/login-rate.json') ?? ['since'=>time(), 'failures'=>0];
            if (time() - (int)$rate['since'] >= 60) { $rate = ['since'=>time(), 'failures'=>0]; }
            if ((int)$rate['failures'] >= 5) { stop_request(429, '尝试次数过多，请一分钟后重试。'); }
            $secret = field($_POST, 'secret');
            $valid = $config['password_hash'] !== ''
                ? (strlen($secret) <= 72 && password_verify($secret, $config['password_hash']))
                : (strlen($secret) === 64 && hash_equals($bundle['token_hash'], hash('sha256', $secret)));
            if (!$valid) {
                $rate['failures']++;
                write_json($directory . '/login-rate.json', $rate);
                stop_request(401, '密码或管理密钥不正确。请返回面板重试。');
            }
            write_json($directory . '/login-rate.json', ['since'=>time(), 'failures'=>0]);
            session_regenerate_id(true);
            $_SESSION['auth_revision'] = $config['revision'];
            $_SESSION['auth_until'] = time() + 1800;
            redirect_panel($panelPath, '已登录管理面板。');
        }
        if (!$access) { stop_request(401, '请先登录管理面板。'); }
        if ($action === 'logout') {
            $_SESSION = [];
            session_regenerate_id(true);
            redirect_panel($panelPath, '已退出。');
        }
        if ($action === 'password') {
            if ($config['password_hash'] !== '' && !password_verify(field($_POST, 'current_password'), $config['password_hash'])) {
                stop_request(401, '当前密码不正确，设置未更改。');
            }
            $mode = field($_POST, 'mode');
            if (!in_array($mode, ['set', 'remove'], true)) { stop_request(400); }
            $password = field($_POST, 'new_password');
            if ($mode === 'set' && (strlen($password) < 8 || strlen($password) > 72 ||
                str_contains($password, "\0") || $password !== field($_POST, 'confirm_password'))) {
                stop_request(400, '新密码须为 8–72 字节，且两次输入相同。');
            }
            $backupDirectory = $directory . '/panel-backups';
            if (!is_dir($backupDirectory) && !mkdir($backupDirectory, 0700)) { throw new RuntimeException('storage'); }
            write_json($backupDirectory . '/' . time() . '-' . bin2hex(random_bytes(6)) . '.json', $config);
            $config = ['password_hash'=>$mode === 'set' ? password_hash($password, PASSWORD_DEFAULT) : '',
                'revision'=>bin2hex(random_bytes(32))];
            write_json($directory . '/panel.json', $config);
            session_regenerate_id(true);
            $_SESSION['auth_revision'] = $config['revision'];
            $_SESSION['auth_until'] = time() + 1800;
            redirect_panel($panelPath, $mode === 'set' ? '管理密码已设置，其他登录已失效。' : '已取消额外密码；请保管好私密管理链接。');
        }
        if ($action==='rescue' || $action==='rescue-resume') {
            if (field($_POST,'confirmation')!=='RESCUE') { stop_request(400,'请确认救机操作及连接中断范围。'); }
            if ($action==='rescue-resume') {
                if (is_file($directory.'/running.json') || is_file($directory.'/request.json')) { stop_request(409,'仍有管理任务记录；请先检查中断任务及操作前备份，再恢复。'); }
                if (is_file($directory.'/rescue-paused') && !unlink($directory.'/rescue-paused')) { throw new RuntimeException('storage'); }
                write_json($directory.'/launch-error.json',[]);
                write_json($directory.'/wake.json',['status'=>'busy','checked_at'=>0]);
                redirect_panel($panelPath,'已允许自动恢复；仍须通过进程余量检查，保活会再次检查核心。');
            }
            $scope=field($_POST,'scope');
            if (!in_array($scope,['service','account'],true)) { stop_request(400); }
            $previous=read_json($directory.'/rescue-result.json');
            $pending=explode("\n",(string)@file_get_contents($directory.'/rescue.request'));
            if ((int)($previous['checked_at'] ?? 0)>time()-30 || (int)($pending[2] ?? 0)>time()-120) { stop_request(409,'救机请求尚在处理或刚完成，请稍后刷新。'); }
            $temp=tempnam($directory,'.rescue-');
            if ($temp===false) { throw new RuntimeException('storage'); }
            try {
                $body=$scope."\n".bin2hex(random_bytes(16))."\n".time()."\n";
                if (file_put_contents($temp,$body)!==strlen($body) || !chmod($temp,0600) || !rename($temp,$directory.'/rescue.request')) { throw new RuntimeException('storage'); }
            } finally { if (is_file($temp)) { @unlink($temp); } }
            redirect_panel($panelPath,'救机请求已交给现有保活；通常数秒后执行，完成后暂停自动启动。请稍后刷新查看。');
        }
        if (!in_array($action, ['change-ports','change-domain','default-domain','share-create','share-renew','share-restore','share-revoke','share-delete','share-prune','backup-refresh','backup-prune','backup-delete','backup-pin','rules-save'], true)) { stop_request(400); }
        $task = ['id'=>bin2hex(random_bytes(16)), 'action'=>$action, 'created_at'=>time()];
        if ($action === 'rules-save') {
            $mode=field($_POST,'rules-mode');
            if (!in_array($mode,['default','paste','url'],true)) { stop_request(400); }
            try {
                $ini=$mode==='default' ? acl_default() : ($mode==='url' ? acl_fetch(trim(field($_POST,'rules-url'))) : field($_POST,'rules-ini'));
                acl_compile($ini,json_decode($bundle['content']['p09'],true,512,JSON_THROW_ON_ERROR));
            } catch (Throwable $e) { throw new PanelError($e->getMessage(),422); }
            $task['rules']=['mode'=>$mode==='url'?'url':($mode==='default'?'default':'custom'),'ini'=>$ini];
            if ($mode==='url') { $task['rules']['url']=trim(field($_POST,'rules-url')); }
        } elseif ($action === 'change-domain' || $action === 'default-domain') {
            if (field($_POST,'confirmation')!=='MOVE') { stop_request(400,'请确认域名迁移和订阅地址变化。'); }
            if ($action==='change-domain') {
                $domain=strtolower(trim(field($_POST,'domain')));
                if (!website_domain($domain)) { stop_request(400,'请输入完整域名，不含协议、路径、端口或通配符。'); }
                $task['domain']=$domain;
            }
        } elseif ($action === 'change-ports') {
            $protocol = field($_POST, 'protocol');
            if (!in_array($protocol, ['all', 'vless', 'tuic', 'hysteria2'], true)) { stop_request(400); }
            $task['protocol'] = $protocol;
        } elseif (in_array($action, ['share-create','share-renew','share-restore'], true)) {
            $minutes = field($_POST, 'minutes');
            $creating = $action === 'share-create';
            $label = $creating ? trim(field($_POST, 'label')) : '';
            if (!preg_match('/^[0-9]+$/D', $minutes) || (int)$minutes < 1 || (int)$minutes > 527040 ||
                ($creating && !preg_match('/^.{0,80}$/usD', $label))) {
                stop_request(400, $creating ? '有效期须为 1–527040 分钟，名称不超过 80 个汉字。' : '续期时长须为 1–527040 个整分钟。');
            }
            $task['duration'] = (int)$minutes * 60;
            if ($creating) {
                $task['label'] = $label;
                $alias=trim(field($_POST,'alias'));
                if ($alias!=='' && !preg_match('/^[A-Za-z0-9_-]{8,64}$/D',$alias)) { stop_request(400,'路径别名须为 8–64 个英文字母、数字、下划线或短横线。'); }
                if ($alias!=='') {
                    if (hash_equals($bundle['token_hash'] ?? '',hash('sha256',$alias)) ||
                        in_array($alias,array_column($bundle['share_index'] ?? [],'token'),true)) { stop_request(409,'该路径已被使用，请选择其他别名。'); }
                    $task['alias']=$alias;
                }
            } else {
                $id = field($_POST, 'share_id');
                if (!preg_match('/^[0-9a-f]{32}$/D', $id)) { stop_request(400); }
                $restore = $action === 'share-restore';
                if ($restore && field($_POST, 'confirmation') !== 'RESTORE') { stop_request(400, '请确认重新授权原分享的所有持有人。'); }
                foreach ($bundle['share_index'] ?? [] as $entry) {
                    if ($entry['id'] !== $id) { continue; }
                    if ((string)$entry['expires_at'] !== field($_POST, 'previous_expiry')) { break; }
                    if ($restore) {
                        if ($entry['revoked_at'] <= 0 || (string)$entry['revoked_at'] !== field($_POST, 'previous_revoked_at')) { break; }
                        $task['previous_revoked_at'] = $entry['revoked_at'];
                    } elseif ($entry['revoked_at'] !== 0) { break; }
                    $task['share_id'] = $id;
                    $task['previous_expiry'] = $entry['expires_at'];
                    break;
                }
                if (!isset($task['share_id'])) { stop_request(409, '分享记录已变化，请刷新面板后重新选择可续期的分享。'); }
            }
        } elseif ($action === 'backup-delete' || $action === 'backup-pin') {
            $revision=field($_POST,'revision');
            $ids=$action==='backup-pin' ? [field($_POST,'backup_id')] : ($_POST['backup_ids'] ?? null);
            if (!preg_match('/^[0-9a-f]{64}$/D',$revision) || !is_array($ids) ||
                count($ids)<1 || count($ids)>1000 || array_keys($ids)!==range(0,count($ids)-1)) { stop_request(400); }
            foreach ($ids as $id) {
                if (!is_string($id) || !preg_match('/^[0-9]{8}-[0-9]{6}-[0-9]+-[0-9a-f]{6}$/D',$id)) { stop_request(400); }
            }
            if (count(array_unique($ids))!==count($ids)) { stop_request(400); }
            $catalog=read_json($directory.'/backups.json');
            if (($catalog['revision'] ?? '')!==$revision) { stop_request(409,'备份清单已变化，请刷新后重试。'); }
            $entries=array_column($catalog['items'] ?? [],null,'id');
            foreach ($ids as $id) {
                if (!isset($entries[$id]) || ($action==='backup-delete' &&
                    (!($catalog['can_prune'] ?? false) || ($entries[$id]['protected'] ?? true)))) { stop_request(409,'所选备份不存在或受保护。'); }
            }
            $task['revision']=$revision;
            if ($action==='backup-pin') {
                if (!in_array(field($_POST,'pinned'),['0','1'],true)) { stop_request(400); }
                $task['backup_id']=$ids[0];$task['pinned']=field($_POST,'pinned')==='1';
            } else { $task['backup_ids']=$ids; }
        } elseif ($action === 'backup-prune') {
            $keep = field($_POST, 'keep');
            $revision = field($_POST, 'revision');
            if (!preg_match('/^[0-9]+$/D', $keep) || (int)$keep < 1 || (int)$keep > 1000 ||
                !preg_match('/^[0-9a-f]{64}$/D', $revision)) {
                stop_request(400, '保留数量须为 1–1000，请先刷新备份清单。');
            }
            $task['keep'] = (int)$keep;
            $task['revision'] = $revision;
        } elseif ($action === 'share-revoke' || $action === 'share-delete') {
            $id = field($_POST, 'share_id');
            if (!preg_match('/^[0-9a-f]{32}$/D', $id)) { stop_request(400); }
            if ($action === 'share-delete') {
                foreach ($bundle['share_index'] ?? [] as $entry) {
                    if (($entry['id'] ?? '') === $id && (int)($entry['revoked_at'] ?? 0) === 0 &&
                        (int)($entry['expires_at'] ?? 0) > time()) {
                        stop_request(409, '有效分享请先撤销，再删除记录。');
                    }
                }
            }
            $task['share_id'] = $id;
        }
        // Shared with the worker's atomic claim. Only a fixed command is queued.
        if (!@mkdir($directory . '/queue.lock', 0700)) { stop_request(409, '请求正在处理，请稍后重试。'); }
        try {
            if (is_file($directory . '/request.json') || is_file($directory . '/running.json')) {
                throw new PanelError('已有操作排队或执行中，请等待结果。', 409);
            }
            $last = read_json($directory . '/result.json');
            if ($action === 'change-ports' && $last !== null && time() - (int)($last['updated_at'] ?? 0) < 60) {
                throw new PanelError('请等待上次操作结束至少一分钟后再更换端口。', 429);
            }
            write_json($directory . '/result.json', ['id'=>$task['id'], 'status'=>'queued', 'action'=>$action, 'updated_at'=>time()]);
            write_json($directory . '/request.json', $task);
        } finally {
            @rmdir($directory . '/queue.lock');
        }
        redirect_panel($panelPath, '已提交操作，页面会自动更新结果。');
    } catch (PanelError $error) {
        stop_request($error->getCode(), $error->getMessage());
    } catch (Throwable $error) {
        stop_request(503, '无法保存操作，请稍后重试。');
    } finally {
        flock($lock, LOCK_UN);
        fclose($lock);
    }
}

$result = read_json($directory . '/result.json') ?? ['status'=>'idle', 'updated_at'=>0];
$state = $result['status'] ?? 'idle';
$messages = ['idle'=>'尚未提交操作。', 'queued'=>'已排队，等待保活处理（通常约 5 秒）。',
    'running'=>'正在备份并应用更改，请稍候。', 'success'=>'操作完成，请在客户端更新订阅。',
    'failed'=>'操作失败。请检查服务状态和私有备份中的记录，再决定是否重试。',
    'expired'=>'请求已过期，未执行。', 'rejected'=>'请求格式无效，未执行。'];
$message = $messages[$state] ?? '状态未知，请检查服务。';
if ($state === 'success' && in_array($result['action'] ?? '', ['share-delete','share-prune'], true)) {
    $message = '已清理失效分享记录。';
}
if ($state === 'success' && ($result['action'] ?? '') === 'backup-prune') { $message = '旧备份清理完成。'; }
if ($state === 'success' && ($result['action'] ?? '') === 'backup-delete') { $message = '所选备份已删除。'; }
if ($state === 'success' && ($result['action'] ?? '') === 'backup-pin') { $message = '备份钉住状态已保存。'; }
if ($state === 'success' && ($result['action'] ?? '') === 'backup-refresh') { $message = '备份清单已更新。'; }
if ($state === 'success' && ($result['action'] ?? '') === 'share-restore') { $message = '分享已恢复并续期，原链接和已导入的节点已重新生效。'; }
if ($state === 'success' && ($result['action'] ?? '') === 'share-renew') { $message = '分享已续期，原订阅地址和已导入节点可继续使用。'; }
if ($state === 'success' && ($result['action'] ?? '') === 'rules-save') { $message = '规则模板已保存，请更新 c 格式订阅。'; }
if ($state === 'success' && in_array($result['action'] ?? '', ['change-domain','default-domain'],true)) { $message = '网站及私有数据已迁移，请使用新域名的订阅和管理入口。'; }
if ($state === 'failed' && in_array($result['action'] ?? '', ['change-domain','default-domain'],true)) {
    $message = (string)((read_json($directory.'/website-status.json') ?? [])['error'] ?? '网站操作未完整完成，请检查当前站点与迁移记录。');
}
if (in_array($state, ['queued', 'running'], true) && time() - (int)($result['updated_at'] ?? 0) > 600) {
    $message = '等待超时，无法确认操作结果。请检查保活状态；系统不会自动重复执行。';
}
$ports = array_intersect_key($bundle['ports'] ?? [], array_flip(['vless', 'tuic', 'hysteria2']));
$rules = $bundle['rules'] ?? ['mode'=>'default'];
$rulesRevision = hash('sha256',json_encode($rules));
$rulesStatus = acl_status($rules,$directory.'/rules-state.json');
$wakeStatus = subscription_wake_status($directory);
$website=(string)($bundle['website'] ?? '');
if (!website_domain($website)) { $website=''; }
if (field($_GET, 'view') === 'status') {
    if (!$access) { stop_request(401); }
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['status'=>$state, 'message'=>$message, 'ports'=>$ports,'shares'=>$bundle['share_index'] ?? [],
        'backups'=>read_json($directory . '/backups.json'),'rules_revision'=>$rulesRevision,'rules_status'=>$rulesStatus,
        'notices'=>subscription_notices($rulesStatus,$wakeStatus),'core_status'=>$wakeStatus,'website'=>$website,
        'rescue'=>read_json($directory.'/rescue-result.json')], JSON_UNESCAPED_UNICODE);
    exit;
}
$notice = (string)($_SESSION['notice'] ?? '');
unset($_SESSION['notice']);
$rulesMode = ($rules['mode'] ?? 'default')==='custom' ? 'paste' : ($rules['mode'] ?? 'default');
$subscriptionOrigin = 'https://' . ($website!=='' ? $website : (string)($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME']));
$subscriptionBase = $subscriptionOrigin . '/' . $token;
$csrf = $_SESSION['csrf'];
session_write_close();
header('Content-Type: text/html; charset=utf-8');
?>
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>节点管理</title>
<style nonce="<?= h($nonce) ?>">
:root{color-scheme:light dark;font:16px/1.6 system-ui,sans-serif}body{margin:0;background:#111827;color:#e5e7eb}
main{max-width:680px;margin:44px auto;padding:0 20px 40px}h1{font-size:28px;margin-bottom:6px}h2{font-size:20px}
section{background:#1f2937;border:1px solid #374151;border-radius:12px;padding:22px;margin:20px 0}
p{margin:10px 0}.muted{color:#b7c2d2}label{display:block;margin:14px 0 6px}input,select,button{font:inherit;border-radius:7px;box-sizing:border-box}
input,select,textarea{width:100%;padding:9px;background:#111827;color:#fff;border:1px solid #596579}textarea{min-height:180px;box-sizing:border-box;resize:vertical}
button{padding:10px 18px;margin-top:16px;border:0;background:#93c5fd;color:#102239;cursor:pointer}button:disabled{opacity:.5;cursor:wait}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:9px;border-bottom:1px solid #374151}
.notice{padding:12px;border-left:3px solid #93c5fd;background:#1f2937}small{display:block;margin-top:9px;color:#b7c2d2}
.warning{border-left-color:#fbbf24;color:#fde68a}
.backup-list{max-height:280px;overflow:auto} .backup-list td{font-size:14px}
.rescue-form input[type=checkbox]{width:auto;margin-right:8px}
</style>
</head>
<body><main><h1>节点管理</h1><p class="muted">更换端口后，订阅地址保持不变。</p>
<p id="core-status" class="notice warning" role="status" hidden></p>
<?php if ($notice !== ''): ?><p class="notice"><?= h($notice) ?></p><?php endif ?>
<?php if (!$access): ?>
<section><h2>登录管理面板</h2>
<p>请输入管理密码。客户端订阅更新不需要这个密码。</p>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="login">
<label for="secret"><?= $config['password_hash'] !== '' ? '管理密码' : '管理密钥' ?></label>
<input id="secret" name="secret" type="password" autocomplete="current-password" required maxlength="72"><button>登录</button></form></section>
<?php else: ?>
<section><h2>当前端口</h2><table><thead><tr><th>协议</th><th>端口</th><th>操作</th></tr></thead><tbody>
<?php foreach (['vless'=>'VLESS / TCP', 'tuic'=>'TUIC / UDP', 'hysteria2'=>'HY2 / UDP'] as $protocol=>$label): ?>
<tr><td><?= h($label) ?></td><td id="port-<?= h($protocol) ?>"><?= h((string)($ports[$protocol] ?? '—')) ?></td><td>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="change-ports"><input type="hidden" name="protocol" value="<?= h($protocol) ?>">
<button class="port-action" aria-label="更换 <?= h($protocol === 'hysteria2' ? 'HY2' : strtoupper($protocol)) ?> 端口" <?= in_array($state, ['queued','running'], true) ? 'disabled' : '' ?>>更换</button></form></td></tr>
<?php endforeach ?></tbody></table><p id="status" role="status"><?= h($message) ?></p>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="change-ports">
<input type="hidden" name="protocol" value="all"><button class="port-action" id="change-ports" <?= in_array($state, ['queued','running'], true) ? 'disabled' : '' ?>>更换全部端口</button></form>
<small>单独更换只改变选中端口，其余端口保持不变。操作前自动备份，重启时连接会短暂中断。完成后请更新客户端订阅。</small></section>
<section><h2>网站域名</h2>
<p>当前入口：<a href="<?= h($subscriptionBase) ?>" rel="noreferrer"><?= h($subscriptionBase) ?></a></p>
<p>请先将新域名解析到本服务器的网站 IP。验证 HTTPS 后迁移网站、证书私钥及备份目录，并撤掉旧网站。</p>
<p>迁移完成后，仅替换原链接中的域名，保留路径。请先确认新网站已通过 HTTPS 验证，再使用新地址。</p>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="change-domain">
<label for="website-domain">新的网站域名</label><input id="website-domain" name="domain" maxlength="253" placeholder="example.com" required>
<label><input type="checkbox" name="confirmation" value="MOVE" required>确认迁移，完成后手动更新客户端订阅域名</label>
<button class="domain-action" <?= in_array($state, ['queued','running'], true) ? 'disabled' : '' ?>>验证并更换域名</button></form>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="default-domain">
<label><input type="checkbox" name="confirmation" value="MOVE" required>确认迁回本账号的默认网站域名</label><button class="domain-action">恢复默认域名</button></form>
<small>会短暂重启核心。网站 HTTPS 证书单独申请；节点端口和认证不变。若节点证书仍包含旧网站域名，本次改为独立固定 SNI 并重新生成证书，客户端需更新订阅；后续迁移复用证书。</small></section>
<section><h2>进程救机</h2>
<p>清理后暂停自动启动，保留保活、可识别的 SSH 登录会话及 PHP 面板进程。全账号清理会中断 FRPC 等其他应用；不删除配置或备份。</p>
<?php foreach (['service'=>'清理本服务','account'=>'清理本账号其他进程'] as $scope=>$label): ?>
<form method="post" class="rescue-form"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="rescue"><input type="hidden" name="scope" value="<?= h($scope) ?>">
<label><input type="checkbox" name="confirmation" value="RESCUE" required>我确认<?= $scope==='account'?'中断本账号其他应用，暂停自动启动':'中断本服务连接，暂停自动启动' ?></label><button><?= h($label) ?></button></form>
<?php endforeach ?>
<p id="rescue-status" role="status"></p>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="rescue-resume"><input type="hidden" name="confirmation" value="RESCUE"><button>恢复自动运行</button></form>
<small>由现有保活处理，无单独调用地址。保活已停止、正阻塞于其他任务、进程表无法读取或网站无法响应时，不能保证救机；外部定时任务仍可能重新启动其他应用。</small></section>
<section><h2>管理密码</h2><p><?= $config['password_hash'] === '' ? '当前未设置额外密码。持有完整私密管理链接的人可以更换端口和设置密码。' : '已开启密码保护。修改或取消密码需要验证当前密码。' ?></p>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="password">
<?php if ($config['password_hash'] !== ''): ?><label for="current_password">当前密码</label><input id="current_password" name="current_password" type="password" autocomplete="current-password" required maxlength="72"><?php endif ?>
<label for="mode">保护方式</label><select id="mode" name="mode"><option value="set">设置 / 更换密码</option><option value="remove">不设额外密码</option></select>
<label for="new_password">新密码（8–72 字节）</label><input id="new_password" name="new_password" type="password" autocomplete="new-password" maxlength="72">
<label for="confirm_password">再次输入新密码</label><input id="confirm_password" name="confirm_password" type="password" autocomplete="new-password" maxlength="72"><button>保存密码设置</button></form>
<?php if ($config['password_hash'] !== '' || !$strong): ?><form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="logout"><button>退出登录</button></form><?php endif ?>
</section>
<section><h2>限时分享</h2><p>分享使用独立账号。到期或撤销后，已导入的分享节点也会失效。创建、续期和撤销会重启核心，现有连接短暂中断；删除失效记录仅清理历史记录。</p>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="share-create">
<label for="share-label">分享名称</label><input id="share-label" name="label" maxlength="80" placeholder="例如：朋友的手机">
<label for="share-alias">链接路径别名（可选）</label><input id="share-alias" name="alias" minlength="8" maxlength="64" pattern="[A-Za-z0-9_-]{8,64}" placeholder="例如：friends-phone-2026">
<small>留空则随机生成；别名也用作访问凭据，请选较长且难猜的内容。已使用或作废的路径不可重复分配，续期保持原路径。</small>
<label for="share-minutes">有效期（分钟）</label><input id="share-minutes" name="minutes" type="number" min="1" max="527040" value="1440" required>
<small>1440 分钟为一天，10080 分钟为七天。</small><button class="share-action" <?= in_array($state, ['queued','running'], true) ? 'disabled' : '' ?>>生成分享订阅</button></form>
<p id="share-count" class="muted"></p>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="share-prune">
<button id="prune-shares">清理全部已失效记录</button></form>
<small>最多保留 128 条记录。过期或已撤销的分享可以恢复；删除或清理后，原地址永久作废。</small>
<div id="shares"></div>
<form id="share-renew-form" method="post" hidden>
<input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="share-renew"><input type="hidden" name="share_id"><input type="hidden" name="previous_expiry">
<p id="renew-target"></p><label for="renew-minutes">延长时间（分钟）</label><input id="renew-minutes" type="number" name="minutes" min="1" max="527040" value="1440" required>
<input type="hidden" name="previous_revoked_at" disabled>
<small>有效分享从原到期时间延长。已到期或已撤销的分享从本次办理时重新计时。操作会短暂重启核心。</small>
<div id="restore-warning" hidden><label><input type="checkbox" name="confirmation" value="RESTORE" required disabled>我确认让所有持有原链接或已导入节点的人重新获得访问权限。</label></div>
<button id="renew-submit" class="share-action" type="submit">确认续期</button> <button type="button" id="renew-cancel">取消</button></form>
<small>分享地址只响应支持的代理客户端；其他访问和过期地址显示公开宣传页。已分享过的自用账号不会因此撤销。</small></section>
<section><h2>订阅格式与分流</h2>
<p>直接复制完整地址到客户端。自动识别地址按客户端选择格式，其余地址固定格式。以下均为自用订阅。</p>
<?php foreach ([''=>'自动识别客户端','c'=>'Clash / Mihomo','b'=>'Base64 / v2rayN','s'=>'sing-box JSON','n'=>'NekoBox JSON'] as $letter=>$label): $linkId='subscription-'.($letter ?: 'auto'); ?>
<label for="<?= h($linkId) ?>"><?= h($label) ?></label><input id="<?= h($linkId) ?>" readonly value="<?= h($subscriptionBase.($letter!==''?'/'.$letter:'')) ?>">
<button type="button" data-copy="<?= h($linkId) ?>">复制链接</button>
<?php endforeach ?>
<p>内置 ACL4SSR 官方公开规则集，可在本机合并自定义 INI。规则修改不重启核心，不改变节点证书验证。自定义模板仅影响 c 格式。</p>
<p id="rules-status" class="notice<?= ($rulesStatus['status'] ?? '')==='stale'?' warning':'' ?>" role="status" <?= $rulesStatus===null?'hidden':'' ?>><?= h(($rulesStatus['status'] ?? '')==='stale'?'默认模板更新失败，正在使用持久缓存。':'默认模板链接正常。') ?></p>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="rules-save">
<label for="rules-mode">默认模板</label><select id="rules-mode" name="rules-mode">
<?php foreach (['default'=>'内置 ACL4SSR 预设','url'=>'使用 HTTPS 链接作为默认模板','paste'=>'粘贴自定义 INI'] as $mode=>$label): ?>
<option value="<?= h($mode) ?>" <?= $rulesMode===$mode ? 'selected' : '' ?>><?= h($label) ?></option>
<?php endforeach ?></select>
<div id="rules-url-fields"><label for="rules-url">默认模板 HTTPS 链接</label><input id="rules-url" name="rules-url" type="url" maxlength="2048" value="<?= h($rulesMode==='url' ? ($rules['url'] ?? '') : '') ?>" placeholder="https://…/template.ini">
<small>自用和分享订阅均生效。有人拉取订阅且缓存超过一小时时才更新；无人拉取不下载。失败后继续使用持久缓存，五分钟后允许下次请求重试。订阅同时增加 [NOTICE] 英文和 [提醒] 中文两个提醒节点，恢复后下次更新订阅自动消失；该节点仅作提醒。</small></div>
<div id="rules-ini-fields"><label for="rules-ini">自定义 INI 内容</label><textarea id="rules-ini" name="rules-ini" maxlength="262144" spellcheck="false"><?= h($rulesMode==='paste' ? ($rules['ini'] ?? '') : '') ?></textarea></div>
<button class="rules-action" <?= in_array($state, ['queued','running'], true) ? 'disabled' : '' ?>>保存默认模板</button></form>
<label for="rules-override-url">临时模板 HTTPS 链接（不保存为默认）</label><input id="rules-override-url" type="url" maxlength="2048" placeholder="https://…/template.ini">
<label for="rules-link">使用临时模板的完整订阅地址</label><input id="rules-link" readonly placeholder="填写上方临时模板链接后自动生成"><button type="button" data-copy="rules-link">复制链接</button>
<small>也可在订阅 URL 添加 ?f=c&amp;a=模板 HTTPS 地址的 Base64URL 编码，仅替换本次响应的模板，不改变以上默认设置。临时模板下载失败会报错。支持 ruleset、custom_proxy_group 及基本生成开关；不执行脚本或导入任意文件。</small>
</section>
<section><h2>备份清理</h2><p>仅管理本服务的自动操作备份。默认保留全部历史，清理后删除的备份无法恢复。钉住的备份会一直保留，取消钉住后才可清理。</p>
<form method="post"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="backup-refresh">
<button class="backup-action" <?= in_array($state, ['queued','running'], true) ? 'disabled' : '' ?>>刷新备份清单</button></form>
<p id="backup-summary" class="muted"></p>
<form method="post" id="backup-prune-form"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="backup-prune">
<input type="hidden" id="backup-revision" name="revision">
<label for="backup-keep">保留最近几份自动备份</label><input id="backup-keep" name="keep" type="number" min="1" max="1000" value="3" required>
<small>至少保留一份；最近完整恢复点和当前恢复指针额外保护。手动迁移备份、首页备份及密码设置备份由你另行管理。</small>
<p id="backup-plan" role="status"></p><button id="backup-prune" disabled>确认清理旧备份</button></form>
<form method="post" id="backup-delete-form"><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="backup-delete">
<input type="hidden" id="backup-delete-revision" name="revision">
<div class="backup-list"><table><thead><tr><th>选择</th><th>时间（服务器）</th><th>占用</th><th>处理</th><th>钉住</th></tr></thead><tbody id="backup-rows"></tbody></table></div>
<p id="backup-selected-plan" role="status"></p><button id="backup-delete" disabled>删除选中的备份</button></form>
<form method="post" id="backup-pin-form" hidden><input type="hidden" name="csrf" value="<?= h($csrf) ?>"><input type="hidden" name="action" value="backup-pin"><input type="hidden" name="revision"><input type="hidden" name="backup_id"><input type="hidden" name="pinned"></form>
<small>勾选删除只删除选中的条目；按份数清理会跳过钉住的备份。两者都保护最近完整恢复点和当前恢复指针，不重启服务。清单变化时须重新确认。</small></section>
<script nonce="<?= h($nonce) ?>">
const statusURL = new URL(location.href); statusURL.searchParams.set('view', 'status');
const csrf = <?= json_encode($csrf) ?>;
const rulesRevision = <?= json_encode($rulesRevision) ?>;
let rulesDirty=false;
for (const id of ['rules-mode','rules-url','rules-ini','rules-override-url']) {
  document.getElementById(id).addEventListener('input',()=>rulesDirty=true);
}
for (const button of document.querySelectorAll('[data-copy]')) {
  button.addEventListener('click', async () => {
    const input=document.getElementById(button.dataset.copy); input.focus(); input.select();
    try { await navigator.clipboard.writeText(input.value); button.textContent='已复制'; }
    catch (_) { button.textContent='已选中，请复制'; }
    setTimeout(()=>button.textContent='复制链接',2000);
  });
}
function updateRulesFields() {
  const mode=document.getElementById('rules-mode').value;
  document.getElementById('rules-url-fields').hidden=mode!=='url';
  document.getElementById('rules-ini-fields').hidden=mode!=='paste';
  document.getElementById('rules-url').disabled=mode!=='url';
  document.getElementById('rules-url').required=mode==='url';
  document.getElementById('rules-ini').disabled=mode!=='paste';
  document.getElementById('rules-ini').required=mode==='paste';
}
document.getElementById('rules-mode').addEventListener('change',updateRulesFields);
updateRulesFields();
document.getElementById('rules-override-url').addEventListener('input', event => {
  const output=document.getElementById('rules-link'); output.value='';
  try {
    const value=event.target.value.trim(), url=new URL(value);
    if(url.protocol!=='https:' || url.username || url.password) return;
    const encoded=btoa(String.fromCharCode(...new TextEncoder().encode(value))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
    output.value=<?= json_encode($subscriptionBase.'/c?a=') ?>+encoded;
  } catch (_) {}
});
let backupCatalog=null, backupBusy=false, backupSelection=new Set();
function renderRulesStatus(status) {
  const box=document.getElementById('rules-status');box.hidden=!status;
  if(!status) return;
  const date=value=>value?new Date(value*1000).toLocaleString():'未知';
  const stale=status.status==='stale';box.classList.toggle('warning',stale);
  box.textContent=stale ? '默认模板更新失败，正在使用持久缓存。失败时间：'+date(status.failed_at)+'；有效模板时间：'+date(status.updated_at)+'。'+status.error :
    '默认模板链接正常。有效模板时间：'+date(status.updated_at)+'。仅在订阅请求时按需更新。';
}
function renderCoreStatus(status) {
  const messages={failed:'核心恢复失败，请检查服务及私有恢复记录。',disabled:'订阅唤醒不可用，请检查网站 PHP 执行权限。',starting:'正在检查核心，停止时将自动恢复。',busy:'服务正在执行其他操作，稍后拉取订阅会再次检查。'};
  const reasons={'process-limit':'进程余量不足，已阻止启动并预留 SSH 名额。','process-count':'无法统计进程，已阻止启动。','port-register':'临时端口登记失败，核心未启动。','port-restore':'原端口登记尚未完全恢复，恢复记录已保留。',paused:'救机后自动启动已暂停；排查后可点击恢复自动运行。'};
  const message=reasons[status?.reason] || messages[status?.status] || '';
  const box=document.getElementById('core-status');box.hidden=!message;box.textContent=message;
}
function renderRescue(result) {
  const box=document.getElementById('rescue-status');
  box.textContent=!result ? '' : result.status==='completed' ? '最近救机已执行，已发送 '+result.signalled+' 次终止信号；自动启动仍需手动恢复。' : '救机未能读取进程表，未执行清理；自动启动已暂停。';
}
for (const form of document.querySelectorAll('.rescue-form')) form.addEventListener('submit',event=>{
  if (!confirm(form.elements.scope.value==='account'?'确认清理本账号其他进程？FRPC 等应用与代理连接会中断。':'确认中断本服务连接并暂停自动启动？')) event.preventDefault();
});
function sizeText(kib) { return kib<1024 ? kib+' KiB' : (kib/1024).toFixed(1)+' MiB'; }
function renderBackups(catalog, busy) {
  if(backupCatalog?.revision!==catalog?.revision) backupSelection.clear();
  backupCatalog=catalog;backupBusy=busy;
  const rows=document.getElementById('backup-rows');rows.replaceChildren();
  const summary=document.getElementById('backup-summary'), plan=document.getElementById('backup-plan'), button=document.getElementById('backup-prune');
  const keep=Number(document.getElementById('backup-keep').value);
  document.getElementById('backup-revision').value=catalog?.revision || '';
  document.getElementById('backup-delete-revision').value=catalog?.revision || '';
  if (!catalog || !Array.isArray(catalog.items)) {summary.textContent='请先刷新备份清单。';plan.textContent='';button.disabled=true;renderBackupSelection();return;}
  const valid=Number.isInteger(keep) && keep>=1 && keep<=1000;
  let count=0,kib=0;
  summary.textContent=catalog.items.length+' 份自动备份，共占用 '+sizeText(catalog.total_kib)+ '。';
  catalog.items.forEach((item,index)=>{
    const remove=valid && catalog.can_prune && index>=keep && !item.protected;
    if(remove){count++;kib+=item.kib;}
    const id=item.id, time=id.slice(0,4)+'-'+id.slice(4,6)+'-'+id.slice(6,8)+' '+id.slice(9,11)+':'+id.slice(11,13)+':'+id.slice(13,15);
    const row=document.createElement('tr');
    const choice=document.createElement('td'), checkbox=document.createElement('input');
    checkbox.type='checkbox';checkbox.name='backup_ids[]';checkbox.value=id;checkbox.style.width='auto';
    checkbox.disabled=busy || !catalog.can_prune || item.protected;checkbox.checked=backupSelection.has(id) && !item.protected;
    checkbox.setAttribute('aria-label','选择备份 '+time);
    checkbox.addEventListener('change',()=>{if(checkbox.checked) backupSelection.add(id);else backupSelection.delete(id);renderBackupSelection();});
    choice.append(checkbox);row.append(choice);
    for(const value of [time,sizeText(item.kib),remove?'将删除':item.reason || '保留']){const cell=document.createElement('td');cell.textContent=value;row.append(cell);}
    const pinCell=document.createElement('td'), pin=document.createElement('button');pin.type='button';pin.disabled=busy;pin.className='backup-action';
    pin.textContent=item.pinned?'取消钉住':'钉住';pin.setAttribute('aria-label',pin.textContent+' '+time);
    pin.addEventListener('click',()=>{
      const form=document.getElementById('backup-pin-form');form.elements.revision.value=catalog.revision;
      form.elements.backup_id.value=id;form.elements.pinned.value=item.pinned?'0':'1';form.requestSubmit();
    });pinCell.append(pin);row.append(pinCell);
    rows.append(row);
  });
  plan.textContent=!catalog.can_prune ? '未找到完整恢复点，暂不能清理。' : !valid ? '请输入 1–1000 的保留数量。' : '将删除 '+count+' 份旧备份，预计释放 '+sizeText(kib)+'。';
  button.textContent='确认清理 '+count+' 份旧备份';button.disabled=busy || !valid || !catalog.can_prune || count===0;
  renderBackupSelection();
}
function renderBackupSelection() {
  const chosen=(backupCatalog?.items || []).filter(item=>backupSelection.has(item.id) && !item.protected);
  const kib=chosen.reduce((n,item)=>n+item.kib,0);
  document.getElementById('backup-selected-plan').textContent='已选 '+chosen.length+' 份，预计释放 '+sizeText(kib)+'。';
  document.getElementById('backup-delete').disabled=backupBusy || !backupCatalog?.can_prune || chosen.length===0;
}
document.getElementById('backup-delete-form').addEventListener('submit',event=>{
  if(!confirm('删除选中的 '+backupSelection.size+' 份备份？此操作无法撤销。')) event.preventDefault();
});
document.getElementById('backup-keep').addEventListener('input',()=>renderBackups(backupCatalog,backupBusy));
// Keep the open editor outside the list that status polling rebuilds every three seconds.
const renewalForm = document.getElementById('share-renew-form');
document.getElementById('renew-cancel').addEventListener('click',()=>{ renewalForm.hidden=true; });
function openRenewal(share) {
  renewalForm.reset();
  const restore=share.revoked_at>0;
  renewalForm.elements.namedItem('action').value=restore?'share-restore':'share-renew';
  renewalForm.elements.previous_revoked_at.disabled=!restore;
  renewalForm.elements.previous_revoked_at.value=share.revoked_at;
  renewalForm.elements.confirmation.disabled=!restore;
  renewalForm.elements.confirmation.checked=false;
  document.getElementById('restore-warning').hidden=!restore;
  document.getElementById('renew-submit').textContent=restore?'确认恢复并续期':'确认续期';
  renewalForm.elements.share_id.value=share.id;
  renewalForm.elements.previous_expiry.value=share.expires_at;
  document.getElementById('renew-target').textContent=(restore?'恢复并续期':'续期分享')+' · '+(share.label || '未命名分享');
  renewalForm.hidden=false;
  document.getElementById('renew-minutes').focus();
}
function renderShares(shares, busy) {
  const box = document.getElementById('shares'); box.replaceChildren();
  const inactive=shares.filter(s=>s.revoked_at || s.expires_at*1000<=Date.now()).length;
  document.getElementById('share-count').textContent='已保留 '+shares.length+' / 128 条记录，其中 '+inactive+' 条已失效。';
  document.getElementById('prune-shares').disabled=busy || inactive===0;
  if (!renewalForm.hidden && !shares.some(share => share.id===renewalForm.elements.share_id.value &&
      String(share.revoked_at)===renewalForm.elements.previous_revoked_at.value &&
      String(share.expires_at)===renewalForm.elements.previous_expiry.value)) {
    renewalForm.hidden=true;
  }
  for (const share of shares) {
    const item=document.createElement('div'); item.className='notice';
    const expired=share.expires_at * 1000 <= Date.now();
    const label=document.createElement('p'); label.textContent=(share.label || '未命名分享') + ' · ' + (share.revoked_at ? '已撤销' : expired ? '已到期' : '有效');
    const time=document.createElement('small'); time.textContent='到期：'+new Date(share.expires_at*1000).toLocaleString();
    item.append(label,time);
    if (!share.revoked_at && !expired) {
      const input=document.createElement('input');input.readOnly=true;input.value=<?= json_encode($subscriptionOrigin) ?>+'/'+share.token;input.setAttribute('aria-label','分享订阅地址');item.append(input);
    }
    const form=document.createElement('form');form.method='post';
    const action=share.revoked_at || expired ? 'share-delete' : 'share-revoke';
    for (const [name,value] of Object.entries({csrf,action,share_id:share.id})) {const field=document.createElement('input');field.type='hidden';field.name=name;field.value=value;form.append(field);}
    const button=document.createElement('button');button.className='share-action';button.disabled=busy;
    const renew=document.createElement('button');renew.type='button';renew.className='share-action';renew.disabled=busy;
    renew.textContent=share.revoked_at?'恢复并续期':'续期';renew.addEventListener('click',()=>openRenewal(share));form.append(renew,' ');
    button.textContent=action==='share-delete' ? '删除记录' : '撤销分享';form.append(button);item.append(form);
    box.append(item);
  }
}
async function refreshStatus() {
  try {
    const response = await fetch(statusURL, {cache:'no-store', headers:{Accept:'text/html'}});
    if (response.status === 401) { location.reload(); return; }
    if (!response.ok) { throw new Error('status'); }
    const data = await response.json();
    if (data.website!==<?= json_encode($website) ?> && !['queued','running'].includes(data.status)) { location.reload(); return; }
    renderCoreStatus(data.core_status);
    renderRescue(data.rescue);
    if (!rulesDirty && data.rules_revision!==rulesRevision) { location.reload(); return; }
    document.getElementById('status').textContent = data.message;
    renderRulesStatus(data.rules_status);
    for (const protocol of ['vless','tuic','hysteria2']) {
      document.getElementById('port-' + protocol).textContent = data.ports[protocol] ?? '—';
    }
    for (const button of document.querySelectorAll('.port-action, .share-action, .backup-action, .rules-action, .domain-action')) {
      button.disabled = ['queued','running'].includes(data.status);
    }
    renderShares(data.shares, ['queued','running'].includes(data.status));
    renderBackups(data.backups, ['queued','running'].includes(data.status));
  } catch (_) { document.getElementById('status').textContent = '暂时无法获取状态，请刷新页面查看。'; }
}
setInterval(refreshStatus, 3000);
renderRulesStatus(<?= json_encode($rulesStatus,JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>);
renderCoreStatus(<?= json_encode($wakeStatus,JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>);
renderRescue(<?= json_encode(read_json($directory.'/rescue-result.json'),JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>);
renderShares(<?= json_encode($bundle['share_index'] ?? [], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>, <?= in_array($state, ['queued','running'], true) ? 'true' : 'false' ?>);
renderBackups(<?= json_encode(read_json($directory . '/backups.json'), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>, <?= in_array($state, ['queued','running'], true) ? 'true' : 'false' ?>);
</script>
<?php endif ?>
</main></body></html>
