// Pinned discussion DATA uses the existing native operator's original requests.
import { createIssueImportEngine } from './issue-import-engine.mjs';
import { parseNativeDiscussionCapture, nativeDiscussionImportSteps, NATIVE_DISCUSSION_CAPTURE_LIMIT } from './native-discussion-source.mjs';
const engine = createIssueImportEngine({ kind: 'native', entity: 'discussion',
  parseCapture: parseNativeDiscussionCapture, issueImportSteps: nativeDiscussionImportSteps,
  CAPTURE_LIMIT: NATIVE_DISCUSSION_CAPTURE_LIMIT });
export const prepareNativeDiscussionImport = engine.prepare;
export const inspectPreparedNativeDiscussionImport = engine.inspect;
export const runNativeDiscussionImport = engine.run;
