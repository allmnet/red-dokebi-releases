param(
  [int]$Port = 18731
)

$state = [Collections.Generic.Dictionary[string,string]]::new()
$listener = [Net.HttpListener]::new()
$listener.Prefixes.Add("http://127.0.0.1:$Port/")
$listener.Start()
Write-Output "READY http://127.0.0.1:$Port/"

try {
  while ($listener.IsListening) {
    $context = $listener.GetContext()
    $method = $context.Request.HttpMethod
    $path = $context.Request.Url.AbsolutePath
    if ($method -eq 'GET' -and $path -eq '/lab/state') {
      $body = if ($state.ContainsKey('enabled')) { '{"enabled":true}' } else { '{"enabled":false}' }
      $status = 200
    } elseif ($method -eq 'POST' -and $path -eq '/lab/state') {
      $state['enabled'] = 'true'
      $body = '{"enabled":true}'
      $status = 200
    } elseif ($method -eq 'DELETE' -and $path -eq '/lab/state') {
      [void]$state.Remove('enabled')
      $body = '{"enabled":false}'
      $status = 200
    } else {
      $body = '{"error":"not_found"}'
      $status = 404
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes($body)
    $context.Response.StatusCode = $status
    $context.Response.ContentType = 'application/json'
    $context.Response.ContentLength64 = $bytes.Length
    $context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $context.Response.OutputStream.Close()
  }
} finally {
  $listener.Stop()
  $listener.Close()
}
