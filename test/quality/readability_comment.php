<?php
// Post or update the readability comment on a pull request.
//
// usage: php readability_comment.php <pr-number> <markdown-file> <triggered: yes|no>
//
// One comment per pull request, found by the marker on its first line. A
// triggered run creates it or replaces its body. A clean run updates an
// existing comment to say the findings are resolved and creates nothing when
// there was no comment. A failure to post is reported on stderr and exits 1,
// so the job log shows it; the readability verdict itself comes from the
// report's exit status.
//
// Environment: READABILITY_TOKEN (bot account) or FORGEJO_TOKEN, plus
// FORGEJO_SERVER_URL / GITHUB_SERVER_URL and FORGEJO_REPOSITORY /
// GITHUB_REPOSITORY as set by the Forgejo runner.

declare(strict_types=1);

const MARKER = '<!-- readability-report -->';

function fail(string $message): never
{
    fwrite(STDERR, "readability: COMMENT NOT POSTED: $message\n");
    exit(1);
}

function env(string ...$names): string
{
    foreach ($names as $name) {
        $value = getenv($name);
        if ($value !== false && $value !== '') {
            return $value;
        }
    }
    return '';
}

/** One API call; returns the decoded JSON body, or null for an empty body. */
function api(string $method, string $url, string $token, ?array $body = null): mixed
{
    $headers = ["Authorization: token $token", 'Accept: application/json'];
    $options = ['method' => $method, 'timeout' => 30, 'ignore_errors' => true];
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
        $options['content'] = json_encode($body, JSON_THROW_ON_ERROR);
    }
    $options['header'] = implode("\r\n", $headers);
    $response = file_get_contents($url, false, stream_context_create(['http' => $options]));
    if ($response === false) {
        fail("$method $url: no response");
    }
    $status = (int) (explode(' ', $http_response_header[0] ?? '')[1] ?? 0);
    if ($status < 200 || $status >= 300) {
        fail("$method $url: HTTP $status: " . substr($response, 0, 300));
    }
    return $response === '' ? null : json_decode($response, true, 512, JSON_THROW_ON_ERROR);
}

/** The issue comments endpoint returns every comment and has no paging. */
function findComment(string $issue, string $token): ?int
{
    $comments = api('GET', "$issue/comments", $token);
    if (!is_array($comments)) {
        fail("GET $issue/comments: expected a list of comments");
    }
    foreach ($comments as $comment) {
        if (str_starts_with((string) ($comment['body'] ?? ''), MARKER)) {
            return (int) $comment['id'];
        }
    }
    return null;
}

if ($argc !== 4) {
    fwrite(STDERR, "usage: php readability_comment.php <pr-number> <markdown-file> <yes|no>\n");
    exit(2);
}
[, $pr, $markdownPath, $triggered] = $argv;
$token = env('READABILITY_TOKEN', 'FORGEJO_TOKEN');
$server = env('FORGEJO_SERVER_URL', 'GITHUB_SERVER_URL');
$repo = env('FORGEJO_REPOSITORY', 'GITHUB_REPOSITORY');
if ($token === '' || $server === '' || $repo === '') {
    fail('token, server URL or repository unset');
}
$body = file_get_contents($markdownPath);
if ($body === false) {
    fail("cannot read $markdownPath");
}

$issue = "$server/api/v1/repos/$repo/issues/$pr";
$existing = findComment($issue, $token);
if ($existing !== null) {
    api('PATCH', "$server/api/v1/repos/$repo/issues/comments/$existing", $token, ['body' => $body]);
    echo "readability: updated comment $existing on #$pr\n";
} elseif ($triggered === 'yes') {
    $created = api('POST', "$issue/comments", $token, ['body' => $body]);
    echo "readability: posted comment {$created['id']} on #$pr\n";
}
