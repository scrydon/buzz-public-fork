part of '../media_upload.dart';

extension _GovernedMediaUploadHeaders on MediaUploadService {
  Map<String, String> _buildUploadHeaders({
    required String mimeType,
    required String sha256,
    String? channelId,
    String? displayFilename,
  }) {
    final headers = <String, String>{
      'Authorization': _buildUploadAuthHeader(sha256),
      'Content-Type': mimeType,
      'X-SHA-256': sha256,
    };
    headers.addAll(
      _governedMediaHeaders(
        channelId: channelId,
        displayFilename: displayFilename,
      ),
    );
    return headers;
  }
}

Map<String, String> _governedMediaHeaders({
  String? channelId,
  String? displayFilename,
}) {
  if (channelId == null) return const {};
  return {
    'X-Buzz-Media-Channel-Id': channelId,
    if (displayFilename != null)
      'X-Buzz-Media-Filename': base64Url
          .encode(utf8.encode(displayFilename))
          .replaceAll('=', ''),
  };
}

String _safeAttachmentFilename(String filename) {
  final segments = filename.split(RegExp(r'[/\\]'));
  final basename = segments.isEmpty ? '' : segments.last;
  final sanitized = StringBuffer();
  var byteLength = 0;

  for (final rune in basename.runes) {
    if ((rune >= 0 && rune <= 0x1f) || (rune >= 0x7f && rune <= 0x9f)) {
      continue;
    }
    final character = String.fromCharCode(rune);
    final characterByteLength = utf8.encode(character).length;
    if (byteLength + characterByteLength > 255) break;
    sanitized.write(character);
    byteLength += characterByteLength;
  }

  final safeBasename = sanitized.toString().trim();
  return safeBasename.isEmpty ? 'file' : safeBasename;
}
