<?php
// Wunschformular „Dir fehlt etwas?“ der Cornnector-Seite (Anleitung DE/EN).
// Erwartet POST (fetch, FormData) und antwortet mit JSON {ok: bool}.
// Läuft nur auf einem Server mit PHP und funktionierendem mail() (Mittwald).
// Auf GitHub Pages gibt es kein PHP: dort öffnet die Seite stattdessen das Mailprogramm.

declare(strict_types=1);

const EMPFAENGER = 'hey@cornnector.com';
// Absender muss zur Domain des Servers passen, sonst landen Mails im Spam.
const ABSENDER = 'mail@cornnector.com';
const THEMEN = ['Neue Funktion', 'Verbesserung', 'Fehler', 'Sonstiges', 'New feature', 'Improvement', 'Bug', 'Other', 'Warteliste-Fehler'];

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

function antwort(int $status, bool $ok, string $fehler = ''): void
{
    http_response_code($status);
    echo json_encode($fehler === '' ? ['ok' => $ok] : ['ok' => $ok, 'fehler' => $fehler]);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    antwort(405, false, 'method');
}
// Honeypot: Bots füllen das versteckte Feld aus, dann so tun, als sei alles gut.
if (trim((string)($_POST['website'] ?? '')) !== '') {
    antwort(200, true);
}

$feld = static fn(string $k, int $max): string => mb_substr(trim((string)($_POST[$k] ?? '')), 0, $max);
$einzeilig = static fn(string $s): string => trim(preg_replace('/[\r\n]+/', ' ', $s) ?? '');

$thema = $einzeilig($feld('t', 40));
$msg   = $feld('w', 10000);
$name  = $einzeilig($feld('n', 200));
$email = $einzeilig($feld('e', 200));
$nl    = ($_POST['nl'] ?? '') !== '';

if ($name === '' || $msg === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    antwort(422, false, 'validierung');
}
if (!in_array($thema, THEMEN, true)) {
    $thema = 'Sonstiges';
}

// ---------------------------------------------------------------- Spamschutz
// Übernommen von Bleeding Edge Corns (kontakt/senden.php), angepasst an App-Wünsche:
// 1) Bots ohne JavaScript schicken kein „dauer“ mit, zu schnelle Absender sind Skripte.
// 2) Typische Werbe-Spam-Sätze (als ganze Wörter) und Absender, die unsere Domain nachahmen, werden verworfen.
//    Begriffe, die in echten Funktionswünschen vorkommen können (Telegram, WhatsApp, Leihe/„loan“,
//    „unsubscribe“), stehen bewusst nicht in der Liste: lieber ein Spam zu viel als ein Wunsch zu wenig.
// 3) Höchstens 5 Nachrichten pro Stunde und IP.
// Verworfene Nachrichten bekommen trotzdem {ok: true}, damit Bots nichts merken.
// $pruefeText = false bei der Fehlermeldung der Warteliste: den Text erzeugt unsere Seite selbst
// (Fehlergrund, Browser), dort nur Zeit, Name/E-Mail und Rate-Limit prüfen.
function spam_grund(string $name, string $email, string $text, string $domain, bool $pruefeText = true): string
{
    $dauer = (int)($_POST['dauer'] ?? 0);
    if ($dauer < 3000) {
        return 'zu schnell oder ohne JavaScript';
    }
    $alles = mb_strtolower($name . ' ' . $email . ' ' . ($pruefeText ? $text : ''));
    foreach (['search index', 'searchregister', 'search engine', 'google search', 'first page of google', 'seo', 'backlink', 'backlinks',
              'link building', 'guest post', 'website traffic', 'web traffic', 'more traffic', 'domain registration', 'register your domain',
              'crypto', 'cryptocurrency', 'bitcoin', 'casino', 'viagra', 'cialis', 'forex', 'onlyfans',
              'marketing services', 'web design services', 'increase your sales', 'boost your'] as $satz) {
        // Ganze Wörter: „seo“ trifft nicht „Seoul“, „crypto“ nicht „cryptic“
        // „seo“ nicht im Namen prüfen (koreanischer Name Seo)
        $wo = $satz === 'seo' ? mb_strtolower($email . ' ' . ($pruefeText ? $text : '')) : $alles;
        if (preg_match('/(?<![\p{L}\p{N}])' . preg_quote($satz, '/') . '(?![\p{L}\p{N}])/u', $wo)) {
            return 'Spam-Satz: ' . $satz;
        }
    }
    // Absender wie „search-cornnector.com“: enthält unseren Namen, ist aber nicht unsere Domain (Subdomains erlaubt)
    $stamm = preg_replace('/\.[a-z]+$/', '', $domain);
    $absDomain = mb_strtolower((string)substr(strrchr($email, '@') ?: '', 1));
    if ($absDomain !== '' && $absDomain !== $domain && !str_ends_with($absDomain, '.' . $domain) && str_contains($absDomain, $stamm)) {
        return 'Absender ahmt Domain nach';
    }
    if (!$pruefeText) {
        $text = '';
    }
    // Fremde Links: zwei oder mehr sind fast immer Spam
    preg_match_all('~(https?://|www\.)[^\s]+|\b[a-z0-9-]+\.(live|online|site|xyz|top|click|shop|store|info|biz|ru|cn)\b~i', $text, $m);
    $fremd = array_filter($m[0], static fn($l) => !preg_match('/morphmarket|bleeding-edge-corns|cornnector/i', $l));
    if (count($fremd) >= 2) {
        return 'mehrere fremde Links';
    }
    // Kyrillisch, Chinesisch u. Ä. ohne deutschen oder englischen Text
    if (preg_match('/[\x{0400}-\x{04FF}\x{4E00}-\x{9FFF}]/u', $text)) {
        return 'fremde Schrift';
    }
    // Rate-Limit pro IP (Datei im Temp-Ordner, nur Zeitstempel, keine IP im Klartext)
    $datei = sys_get_temp_dir() . '/form-' . md5(($_SERVER['REMOTE_ADDR'] ?? '') . $domain) . '.txt';
    $jetzt = time();
    $zeiten = array_filter(array_map('intval', @file($datei, FILE_IGNORE_NEW_LINES) ?: []), static fn($t) => $t > $jetzt - 3600);
    if (count($zeiten) >= 5) {
        return 'zu viele Nachrichten';
    }
    $zeiten[] = $jetzt;
    @file_put_contents($datei, implode("\n", $zeiten));
    return '';
}

if (spam_grund($name, $email, $msg, 'cornnector.com', $thema !== 'Warteliste-Fehler') !== '') {
    antwort(200, true);
}

$sprache = ($_POST['lang'] ?? '') === 'en' ? ' [EN]' : '';
$betreff = 'Cornnector' . $sprache . ': ' . $thema;
$text = "Neue Nachricht über „Dir fehlt etwas?“\n\n"
      . "Thema:      {$thema}\n"
      . "Name:       {$name}\n"
      . "E-Mail:     {$email}\n"
      . "Newsletter: " . ($nl ? 'ja (Bestätigung läuft über MailerLite)' : 'nein') . "\n\n"
      . "Nachricht:\n{$msg}\n";

$header = [
    'From' => 'Cornnector Website <' . ABSENDER . '>',
    'Reply-To' => $email,
    'Content-Type' => 'text/plain; charset=UTF-8',
    'Content-Transfer-Encoding' => '8bit',
    'MIME-Version' => '1.0',
];

$ok = mail(EMPFAENGER, '=?UTF-8?B?' . base64_encode($betreff) . '?=', $text, $header);
antwort($ok ? 200 : 500, $ok, $ok ? '' : 'versand');
