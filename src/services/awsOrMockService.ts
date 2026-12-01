import amplifyOutputs from '../../amplify_outputs.json';
import type {
  AttachmentType,
  AuthUser,
  CloudWatchLogEntry,
  CognitoGroup,
  CommunityVisibility,
  ConversationItem,
  MessageItem,
  PublicUserProfile,
  RegisteredUser,
  RestApiStatsResponse,
} from '../types';
import {
  checkAndRecordShareRateLimit,
  validateBio,
  validateCommunityName,
  validateDisplayName,
  validateFileUpload,
  validateGmail,
  validateMessageText,
  validatePassword,
  validateSearchQuery,
  validateUsername,
} from '../utils/security';

export const isRealAwsConfigured = (): boolean => {
  const poolId = amplifyOutputs?.auth?.user_pool_id || '';
  return Boolean(poolId && !poolId.includes('EXAMPLEPOOL'));
};

async function callCognitoPublicApi<T>(
  action: 'SignUp' | 'ConfirmSignUp' | 'ResendConfirmationCode' | 'InitiateAuth',
  payload: Record<string, unknown>
): Promise<T> {
  const region = amplifyOutputs?.auth?.aws_region || 'us-east-1';
  const endpoint = `https://cognito-idp.${region}.amazonaws.com/`;
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-amz-json-1.1',
      'X-Amz-Target': `AWSCognitoIdentityProviderService.${action}`,
    },
    body: JSON.stringify(payload),
  });

  const data = (await res.json()) as Record<string, unknown>;
  if (!res.ok) {
    const errMsg =
      typeof data.message === 'string'
        ? data.message
        : typeof data.__type === 'string'
          ? data.__type
          : `Cognito ${action} failed`;
    throw new Error(errMsg);
  }
  return data as T;
}

function decodeJwtPayload(token: string): Record<string, unknown> {
  try {
    const base64 = token.split('.')[1]?.replace(/-/g, '+').replace(/_/g, '/');
    if (!base64) return {};
    return JSON.parse(atob(base64)) as Record<string, unknown>;
  } catch {
    return {};
  }
}

function getMatchingRedirectUri(uris: string[] | undefined): string {
  const currentOrigin =
    typeof window !== 'undefined' ? `${window.location.origin}/` : 'http://localhost:5173/';
  if (Array.isArray(uris) && uris.length > 0) {
    const exact = uris.find((u) => u.startsWith(currentOrigin.replace(/\/$/, '')));
    if (exact) return exact;
    const httpsUri = uris.find((u) => u.startsWith('https://'));
    if (httpsUri && currentOrigin.startsWith('https://')) return httpsUri;
  }
  return currentOrigin;
}

function getRestApiBaseUrl(): string {
  const endpoint = amplifyOutputs?.custom?.REST?.CloudChatRestApi?.endpoint || '';
  return endpoint.replace(/\/$/, '');
}

/**
 * Returns a valid (non-expired) Cognito ID token, automatically refreshing via
 * REFRESH_TOKEN_AUTH when the 1-hour IdToken expires.
 */
export async function getValidCognitoIdToken(): Promise<string | null> {
  if (!isRealAwsConfigured()) return null;
  const currentToken = getStoreItem('cognito_id_token');
  if (currentToken) {
    const claims = decodeJwtPayload(currentToken);
    const exp = typeof claims.exp === 'number' ? claims.exp : 0;
    const nowSec = Math.floor(Date.now() / 1000);
    if (exp > nowSec + 120) {
      return currentToken;
    }
  }

  const refreshToken = getStoreItem('cognito_refresh_token');
  if (!refreshToken) {
    return currentToken;
  }

  try {
    const authResp = await callCognitoPublicApi<{
      AuthenticationResult?: { IdToken?: string };
    }>('InitiateAuth', {
      AuthFlow: 'REFRESH_TOKEN_AUTH',
      ClientId: amplifyOutputs.auth.user_pool_client_id,
      AuthParameters: {
        REFRESH_TOKEN: refreshToken,
      },
    });

    const refreshedIdToken = authResp.AuthenticationResult?.IdToken;
    if (refreshedIdToken) {
      setStoreItem('cognito_id_token', refreshedIdToken);
      return refreshedIdToken;
    }
  } catch (err) {
    console.warn('Cognito refresh token failed:', err);
  }

  return currentToken;
}

/**
 * Handles Google OAuth redirect (?code=...) by exchanging the authorization code
 * at the Cognito Hosted UI /oauth2/token endpoint for IdToken + RefreshToken.
 */
export async function completeGoogleOAuthCallbackIfPresent(): Promise<AuthUser | null> {
  if (!isRealAwsConfigured() || typeof window === 'undefined') return null;
  const params = new URLSearchParams(window.location.search);
  const code = params.get('code');
  if (!code) return null;

  const domain = amplifyOutputs.auth.oauth?.domain;
  const clientId = amplifyOutputs.auth.user_pool_client_id;
  if (!domain || !clientId) return null;

  const redirectUri = getMatchingRedirectUri(amplifyOutputs.auth.oauth.redirect_sign_in_uri);
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: clientId,
    code,
    redirect_uri: redirectUri,
  });

  try {
    const res = await fetch(`https://${domain}/oauth2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    if (!res.ok) return null;
    const tokens = (await res.json()) as { id_token?: string; refresh_token?: string };
    if (!tokens.id_token) return null;

    setStoreItem('cognito_id_token', tokens.id_token);
    if (tokens.refresh_token) {
      setStoreItem('cognito_refresh_token', tokens.refresh_token);
    }

    const claims = decodeJwtPayload(tokens.id_token);
    const email = String(claims.email || '').toLowerCase();
    const fallbackUname = (email.split('@')[0] || 'google_user')
      .toLowerCase()
      .replace(/[^a-z0-9_]/g, '_');
    const username =
      typeof claims['preferred_username'] === 'string' && claims['preferred_username']
        ? claims['preferred_username'].toLowerCase()
        : fallbackUname;
    const displayName = typeof claims.name === 'string' && claims.name ? claims.name : username;
    const groups: CognitoGroup[] = Array.isArray(claims['cognito:groups'])
      ? (claims['cognito:groups'] as string[]).map((g) => g as CognitoGroup)
      : ['Users'];

    const authUser: AuthUser = {
      id: String(claims.sub || `usr-${Date.now()}`),
      username,
      email,
      displayName,
      bio: '',
      avatarUrl: typeof claims.picture === 'string' ? claims.picture : '',
      groups,
      createdAt: new Date().toISOString(),
      authProvider: 'Google (Amazon Cognito)',
    };

    saveActiveUser(authUser);
    // Clean ?code= from URL
    window.history.replaceState({}, document.title, window.location.pathname);

    await ensureUserProfileInCloud(authUser);
    await syncAllDataFromAwsCloud();
    return authUser;
  } catch (err) {
    console.warn('Google OAuth token exchange failed:', err);
    return null;
  }
}

const s3SignedUrlCache = new Map<string, { url: string; expiresAt: number }>();

async function resolveS3ViewUrls(keys: string[], idToken: string): Promise<void> {
  const baseUrl = getRestApiBaseUrl();
  if (!baseUrl || baseUrl.includes('example.execute-api')) return;

  const now = Date.now();
  const missingKeys = Array.from(new Set(keys)).filter((k) => {
    const cached = s3SignedUrlCache.get(k);
    return !cached || cached.expiresAt < now + 60_000;
  });

  if (missingKeys.length === 0) return;

  try {
    const res = await fetch(`${baseUrl}/api/media/view-urls`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: idToken,
      },
      body: JSON.stringify({
        bucketName: amplifyOutputs.storage?.bucket_name || '',
        keys: missingKeys,
      }),
    });
    if (!res.ok) return;
    const data = (await res.json()) as { urls?: Record<string, string> };
    if (data.urls) {
      const expiresAt = now + 45 * 60 * 1000;
      for (const [key, url] of Object.entries(data.urls)) {
        s3SignedUrlCache.set(key, { url, expiresAt });
      }
    }
  } catch {
    // ignore transient network errors
  }
}

async function fetchCognitoDirectoryUsers(idToken: string): Promise<
  Array<{
    id: string;
    cognitoUsername: string;
    username: string;
    displayName: string;
    email: string;
    groups: CognitoGroup[];
    verified: boolean;
    createdAt: string;
  }>
> {
  const baseUrl = getRestApiBaseUrl();
  if (!baseUrl || baseUrl.includes('example.execute-api')) return [];
  try {
    const res = await fetch(`${baseUrl}/api/users`, {
      method: 'GET',
      headers: { Authorization: idToken },
    });
    if (!res.ok) return [];
    const data = (await res.json()) as {
      users?: Array<{
        id: string;
        cognitoUsername: string;
        username: string;
        displayName: string;
        email: string;
        groups: CognitoGroup[];
        verified: boolean;
        createdAt: string;
      }>;
    };
    return data.users || [];
  } catch {
    return [];
  }
}

async function callAppSyncGraphQL<T>(
  query: string,
  variables: Record<string, unknown> = {}
): Promise<T | null> {
  if (!isRealAwsConfigured() || !amplifyOutputs.data?.url) return null;
  const idToken = await getValidCognitoIdToken();
  if (!idToken) return null;

  const res = await fetch(amplifyOutputs.data.url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: idToken,
    },
    body: JSON.stringify({ query, variables }),
  });

  if (!res.ok) return null;
  const json = (await res.json()) as { data?: T; errors?: Array<{ message: string }> };
  if (json.errors?.length) {
    console.warn('AppSync GraphQL error:', json.errors[0].message);
  }
  return json.data ?? null;
}

/**
 * Syncs all real users (directly from AWS Cognito + AppSync UserProfile),
 * conversations, and messages so users on any browser/device can find each other and chat live.
 */
export async function syncAllDataFromAwsCloud(): Promise<{
  users: RegisteredUser[];
  conversations: ConversationItem[];
  messages: MessageItem[];
} | null> {
  if (!isRealAwsConfigured()) return null;
  const idToken = await getValidCognitoIdToken();
  if (!idToken) return null;

  const [cognitoDirectory, usersData, convsData, msgsData] = await Promise.all([
    fetchCognitoDirectoryUsers(idToken),
    callAppSyncGraphQL<{
      listUserProfiles?: {
        items?: Array<{
          id: string;
          username: string;
          email: string;
          displayName: string;
          cognitoGroup?: string;
          statusMessage?: string;
          createdAt?: string;
        }>;
      };
    }>(`query ListUserProfiles {
      listUserProfiles(limit: 200) {
        items { id username email displayName cognitoGroup statusMessage createdAt }
      }
    }`),
    callAppSyncGraphQL<{
      listConversations?: {
        items?: Array<{
          id: string;
          name: string;
          type?: string;
          visibility?: string;
          description?: string;
          participantUsernames?: string[];
          participantEmails?: string[];
          createdByUsername: string;
          createdByEmail: string;
          lastMessagePreview?: string;
          lastMessageAt?: string;
          createdAt?: string;
        }>;
      };
    }>(`query ListConversations {
      listConversations(limit: 200) {
        items {
          id name type visibility description
          participantUsernames participantEmails
          createdByUsername createdByEmail
          lastMessagePreview lastMessageAt createdAt
        }
      }
    }`),
    callAppSyncGraphQL<{
      listMessages?: {
        items?: Array<{
          id: string;
          conversationId: string;
          senderUsername: string;
          senderEmail: string;
          senderName: string;
          senderGroup?: string;
          content?: string;
          attachmentType?: string;
          attachmentS3Key?: string;
          attachmentFileName?: string;
          attachmentMimeType?: string;
          attachmentSizeBytes?: number;
          status?: string;
          seenByUsernames?: string[];
          createdAt?: string;
        }>;
      };
    }>(`query ListMessages {
      listMessages(limit: 500) {
        items {
          id conversationId senderUsername senderEmail senderName senderGroup
          content attachmentType attachmentS3Key attachmentFileName
          attachmentMimeType attachmentSizeBytes status seenByUsernames createdAt
        }
      }
    }`),
  ]);

  const usersMap = new Map<string, RegisteredUser>();

  // 1. Primary source of truth: live AWS Cognito User Pool directory (GET /api/users)
  for (const cu of cognitoDirectory) {
    if (!cu || !cu.username) continue;
    usersMap.set(cu.username.toLowerCase(), {
      id: cu.id,
      cognitoUsername: cu.cognitoUsername,
      username: cu.username,
      email: cu.email,
      passwordHash: '',
      displayName: cu.displayName || cu.username,
      bio: '',
      groups: cu.groups?.length ? cu.groups : ['Users'],
      verified: cu.verified,
      createdAt: cu.createdAt || new Date().toISOString(),
    });
  }

  // 2. Merge custom bio / displayName edits from AppSync UserProfile table
  for (const u of usersData?.listUserProfiles?.items || []) {
    if (!u || !u.username) continue;
    const key = u.username.toLowerCase();
    const existing = usersMap.get(key);
    usersMap.set(key, {
      id: u.id,
      cognitoUsername: existing?.cognitoUsername,
      username: u.username,
      email: existing?.email || u.email,
      passwordHash: '',
      displayName: u.displayName || existing?.displayName || u.username,
      bio: u.statusMessage || existing?.bio || '',
      groups: existing?.groups || (u.cognitoGroup === 'Admins' ? ['Admins', 'Users'] : ['Users']),
      verified: true,
      createdAt: existing?.createdAt || u.createdAt || new Date().toISOString(),
    });
  }

  // 3. Also backfill any active users seen in conversations or messages
  for (const m of msgsData?.listMessages?.items || []) {
    if (!m || !m.senderUsername) continue;
    const key = m.senderUsername.toLowerCase();
    if (!usersMap.has(key)) {
      usersMap.set(key, {
        id: `backfill-${key}`,
        username: m.senderUsername,
        email: m.senderEmail || '',
        passwordHash: '',
        displayName: m.senderName || m.senderUsername,
        bio: '',
        groups: m.senderGroup === 'Admins' ? ['Admins', 'Users'] : ['Users'],
        verified: true,
        createdAt: m.createdAt || new Date().toISOString(),
      });
    }
  }

  for (const c of convsData?.listConversations?.items || []) {
    if (!c || !c.participantUsernames) continue;
    c.participantUsernames.forEach((uname, idx) => {
      if (!uname) return;
      const key = uname.toLowerCase();
      if (!usersMap.has(key)) {
        usersMap.set(key, {
          id: `backfill-${key}`,
          username: uname,
          email: c.participantEmails?.[idx] || '',
          passwordHash: '',
          displayName: uname,
          bio: '',
          groups: ['Users'],
          verified: true,
          createdAt: c.createdAt || new Date().toISOString(),
        });
      }
    });
  }

  const users: RegisteredUser[] = Array.from(usersMap.values());

  const conversations: ConversationItem[] = (convsData?.listConversations?.items || [])
    .filter((c) => Boolean(c && c.id))
    .map((c): ConversationItem => ({
      id: c.id,
      name: c.name,
      type: c.type === 'COMMUNITY' ? 'COMMUNITY' : 'DIRECT',
      visibility:
        c.type === 'COMMUNITY' ? (c.visibility === 'PRIVATE' ? 'PRIVATE' : 'PUBLIC') : undefined,
      description: c.description || '',
      participantUsernames: (c.participantUsernames || []).filter(Boolean),
      participantEmails: (c.participantEmails || []).filter(Boolean),
      createdByUsername: c.createdByUsername,
      createdByEmail: c.createdByEmail,
      lastMessagePreview: c.lastMessagePreview || 'No messages yet',
      lastMessageAt: c.lastMessageAt || c.createdAt || new Date().toISOString(),
    }))
    .sort((a, b) => new Date(b.lastMessageAt).getTime() - new Date(a.lastMessageAt).getTime());

  // Resolve presigned S3 GET URLs for all image & file attachments so they render on every device
  const s3Keys = (msgsData?.listMessages?.items || [])
    .map((m) => m?.attachmentS3Key)
    .filter((k): k is string => Boolean(k));
  if (s3Keys.length > 0) {
    await resolveS3ViewUrls(s3Keys, idToken);
  }

  const messages: MessageItem[] = (msgsData?.listMessages?.items || [])
    .filter((m) => Boolean(m && m.id))
    .map((m): MessageItem => ({
      id: m.id,
      conversationId: m.conversationId,
      senderUsername: m.senderUsername,
      senderEmail: m.senderEmail,
      senderName: m.senderName,
      senderGroup: m.senderGroup === 'Admins' ? 'Admins' : 'Users',
      content: m.content || '',
      attachmentType:
        m.attachmentType === 'IMAGE' ? 'IMAGE' : m.attachmentType === 'FILE' ? 'FILE' : 'NONE',
      attachmentS3Key: m.attachmentS3Key || undefined,
      attachmentUrl: m.attachmentS3Key ? s3SignedUrlCache.get(m.attachmentS3Key)?.url : undefined,
      attachmentFileName: m.attachmentFileName || undefined,
      attachmentMimeType: m.attachmentMimeType || undefined,
      attachmentSizeBytes: m.attachmentSizeBytes || undefined,
      status: m.status === 'SEEN' ? 'SEEN' : m.status === 'SENT' ? 'SENT' : 'DELIVERED',
      seenByUsernames: m.seenByUsernames || [m.senderUsername],
      createdAt: m.createdAt || new Date().toISOString(),
    }))
    .sort((a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime());

  saveRegisteredUsers(users);
  saveLocalConversations(conversations);
  saveLocalMessages(messages);

  return { users, conversations, messages };
}

export async function ensureUserProfileInCloud(user: AuthUser): Promise<void> {
  if (!isRealAwsConfigured()) return;
  const existingData = await callAppSyncGraphQL<{
    listUserProfiles?: { items?: Array<{ id: string; username: string; email: string }> };
  }>(`query CheckProfiles {
    listUserProfiles(limit: 200) {
      items { id username email }
    }
  }`);

  const exists = (existingData?.listUserProfiles?.items || []).some(
    (p) =>
      p.email?.toLowerCase() === user.email.toLowerCase() ||
      p.username?.toLowerCase() === user.username.toLowerCase()
  );

  if (!exists) {
    await callAppSyncGraphQL(
      `mutation CreateUserProfile($input: CreateUserProfileInput!) {
        createUserProfile(input: $input) {
          id username email displayName cognitoGroup statusMessage createdAt
        }
      }`,
      {
        input: {
          username: user.username,
          email: user.email,
          displayName: user.displayName,
          cognitoGroup: user.groups.includes('Admins') ? 'Admins' : 'Users',
          statusMessage: user.bio || '',
        },
      }
    );
  }
}

const INITIAL_USERS: RegisteredUser[] = [
  {
    id: 'usr-1',
    username: 'ali_raza',
    email: 'ali.raza@gmail.com',
    passwordHash: 'pass123',
    displayName: 'Ali Raza',
    bio: 'BCS 9A · Building serverless apps on AWS',
    groups: ['Users'],
    verified: true,
    createdAt: new Date(Date.now() - 1000 * 60 * 60 * 24 * 18).toISOString(),
  },
  {
    id: 'usr-2',
    username: 'sara_khan',
    email: 'sara.khan@gmail.com',
    passwordHash: 'pass123',
    displayName: 'Sara Khan',
    bio: 'Cloud Computing & DevSecOps enthusiast',
    groups: ['Users'],
    verified: true,
    createdAt: new Date(Date.now() - 1000 * 60 * 60 * 24 * 12).toISOString(),
  },
  {
    id: 'usr-3',
    username: 'hamza_t',
    email: 'hamza.tariq@gmail.com',
    passwordHash: 'pass123',
    displayName: 'Hamza Tariq',
    bio: 'Distributed systems & TypeScript',
    groups: ['Users'],
    verified: true,
    createdAt: new Date(Date.now() - 1000 * 60 * 60 * 24 * 7).toISOString(),
  },
  {
    id: 'usr-4',
    username: 'admin',
    email: 'admin.cloud@gmail.com',
    passwordHash: 'admin123',
    displayName: 'Course Admin',
    bio: 'Cloud Computing Course Coordinator',
    groups: ['Admins', 'Users'],
    verified: true,
    createdAt: new Date(Date.now() - 1000 * 60 * 60 * 24 * 45).toISOString(),
  },
];

const INITIAL_CONVERSATIONS: ConversationItem[] = [
  {
    id: 'conv-comm-cloud-9a',
    name: 'cloud-computing-9a',
    type: 'COMMUNITY',
    visibility: 'PUBLIC',
    description: 'Public community for BCS 9A Cloud Computing discussions & file sharing',
    participantUsernames: ['admin', 'ali_raza', 'sara_khan'],
    participantEmails: ['admin.cloud@gmail.com', 'ali.raza@gmail.com', 'sara.khan@gmail.com'],
    createdByUsername: 'admin',
    createdByEmail: 'admin.cloud@gmail.com',
    lastMessagePreview: 'Sharing the Final Project checklist file here.',
    lastMessageAt: new Date(Date.now() - 1000 * 60 * 15).toISOString(),
  },
  {
    id: 'conv-comm-aws-builders',
    name: 'aws-amplify-builders',
    type: 'COMMUNITY',
    visibility: 'PUBLIC',
    description: 'Open public community for AWS Amplify & serverless builders',
    participantUsernames: ['ali_raza', 'hamza_t'],
    participantEmails: ['ali.raza@gmail.com', 'hamza.tariq@gmail.com'],
    createdByUsername: 'ali_raza',
    createdByEmail: 'ali.raza@gmail.com',
    lastMessagePreview: 'Anyone can search and join this public community.',
    lastMessageAt: new Date(Date.now() - 1000 * 60 * 40).toISOString(),
  },
  {
    id: 'conv-comm-private-core',
    name: 'project-core-private',
    type: 'COMMUNITY',
    visibility: 'PRIVATE',
    description: 'Private community — only creator can add members',
    participantUsernames: ['ali_raza', 'sara_khan'],
    participantEmails: ['ali.raza@gmail.com', 'sara.khan@gmail.com'],
    createdByUsername: 'ali_raza',
    createdByEmail: 'ali.raza@gmail.com',
    lastMessagePreview: 'Private notes shared here.',
    lastMessageAt: new Date(Date.now() - 1000 * 60 * 65).toISOString(),
  },
  {
    id: 'conv-dm-ali-sara',
    name: 'sara_khan',
    type: 'DIRECT',
    participantUsernames: ['ali_raza', 'sara_khan'],
    participantEmails: ['ali.raza@gmail.com', 'sara.khan@gmail.com'],
    createdByUsername: 'ali_raza',
    createdByEmail: 'ali.raza@gmail.com',
    lastMessagePreview: 'Hey! Did you test the OTP verification flow?',
    lastMessageAt: new Date(Date.now() - 1000 * 60 * 25).toISOString(),
  },
];

const INITIAL_MESSAGES: MessageItem[] = [
  {
    id: 'msg-1',
    conversationId: 'conv-comm-cloud-9a',
    senderUsername: 'admin',
    senderEmail: 'admin.cloud@gmail.com',
    senderName: 'Course Admin',
    senderGroup: 'Admins',
    content: 'Welcome to the public Cloud Computing community!',
    attachmentType: 'NONE',
    status: 'SEEN',
    seenByUsernames: ['admin', 'ali_raza', 'sara_khan'],
    createdAt: new Date(Date.now() - 1000 * 60 * 45).toISOString(),
  },
  {
    id: 'msg-2',
    conversationId: 'conv-comm-cloud-9a',
    senderUsername: 'ali_raza',
    senderEmail: 'ali.raza@gmail.com',
    senderName: 'Ali Raza',
    senderGroup: 'Users',
    content: 'Sharing the Final Project checklist file here.',
    attachmentType: 'FILE',
    attachmentS3Key: 'media/files/1732880500-Final_Project_Checklist.pdf',
    attachmentUrl: '#s3-download-checklist',
    attachmentFileName: 'Final_Project_Checklist.pdf',
    attachmentMimeType: 'application/pdf',
    attachmentSizeBytes: 245760,
    status: 'DELIVERED',
    seenByUsernames: ['ali_raza'],
    createdAt: new Date(Date.now() - 1000 * 60 * 15).toISOString(),
  },
  {
    id: 'msg-3',
    conversationId: 'conv-dm-ali-sara',
    senderUsername: 'sara_khan',
    senderEmail: 'sara.khan@gmail.com',
    senderName: 'Sara Khan',
    senderGroup: 'Users',
    content: 'Hey! Did you test the OTP verification flow?',
    attachmentType: 'NONE',
    status: 'DELIVERED',
    seenByUsernames: ['sara_khan'],
    createdAt: new Date(Date.now() - 1000 * 60 * 25).toISOString(),
  },
];

const INITIAL_LOGS: CloudWatchLogEntry[] = [
  {
    id: 'cw-1',
    timestamp: new Date(Date.now() - 1000 * 60 * 40).toISOString(),
    level: 'INFO',
    service: 'cognito-post-confirmation',
    message: 'PostConfirmation Trigger: Added verified Gmail user to default group Users',
    metadata: {
      triggerSource: 'PostConfirmation_ConfirmSignUp',
      userPoolId: amplifyOutputs.auth.user_pool_id,
      assignedGroup: 'Users',
    },
  },
];

const STORAGE_KEYS = {
  USERS: 'cloudchat_users_v3',
  ACTIVE_USER: 'cloudchat_active_user_v3',
  PENDING_OTP: 'cloudchat_pending_otp_v3',
  CONVERSATIONS: 'cloudchat_conversations_v3',
  MESSAGES: 'cloudchat_messages_v3',
  RATE_LIMIT: 'cloudchat_rate_limit_v3',
  LOGS: 'cloudchat_cw_logs_v3',
};

const memoryFallback = new Map<string, string>();
// Keeps password strictly in volatile RAM during AWS Cognito OTP confirmation (never written to localStorage)
let inMemoryPendingPassword: string | null = null;

function getStoreItem(key: string): string | null {
  try {
    if (typeof localStorage !== 'undefined') {
      return localStorage.getItem(key);
    }
  } catch {
    // ignore
  }
  return memoryFallback.get(key) ?? null;
}

function setStoreItem(key: string, value: string): void {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(key, value);
      return;
    }
  } catch {
    // ignore
  }
  memoryFallback.set(key, value);
}

function removeStoreItem(key: string): void {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(key);
      return;
    }
  } catch {
    // ignore
  }
  memoryFallback.delete(key);
}

export interface PendingOtpSignup {
  username: string;
  email: string;
  passwordHash: string;
  displayName: string;
  otpCode: string;
  expiresAt: number;
}

export function loadRegisteredUsers(): RegisteredUser[] {
  const raw = getStoreItem(STORAGE_KEYS.USERS);
  if (raw) {
    try {
      return JSON.parse(raw);
    } catch {
      // ignore
    }
  }
  // Never seed fake test users in live AWS mode
  return isRealAwsConfigured() ? [] : INITIAL_USERS;
}

export function saveRegisteredUsers(users: RegisteredUser[]): void {
  setStoreItem(STORAGE_KEYS.USERS, JSON.stringify(users));
}

export function loadActiveUser(): AuthUser | null {
  const raw = getStoreItem(STORAGE_KEYS.ACTIVE_USER);
  if (raw) {
    try {
      return JSON.parse(raw);
    } catch {
      // ignore
    }
  }
  return null;
}

export function saveActiveUser(user: AuthUser | null): void {
  if (!user) {
    removeStoreItem(STORAGE_KEYS.ACTIVE_USER);
  } else {
    setStoreItem(STORAGE_KEYS.ACTIVE_USER, JSON.stringify(user));
  }
}

export function toAuthUser(u: RegisteredUser): AuthUser {
  return {
    id: u.id,
    username: u.username,
    email: u.email,
    displayName: u.displayName,
    bio: u.bio || '',
    avatarUrl: '',
    groups: u.groups,
    createdAt: u.createdAt,
    authProvider: 'Google (Amazon Cognito)',
  };
}

/**
 * View a user's profile (email is only included when viewing your own profile to prevent data leaks)
 */
export function getUserProfileByUsername(
  targetUsername: string,
  viewerUsername?: string
): PublicUserProfile | null {
  const cleanTarget = targetUsername.trim().toLowerCase().replace(/^@/, '');
  const users = loadRegisteredUsers();
  const found = users.find((u) => u.username.toLowerCase() === cleanTarget);
  if (!found) return null;

  const isOwnProfile =
    Boolean(viewerUsername) &&
    viewerUsername?.trim().toLowerCase() === found.username.toLowerCase();

  return {
    id: found.id,
    username: found.username,
    displayName: found.displayName,
    bio: found.bio || '',
    groups: found.groups,
    createdAt: found.createdAt,
    ...(isOwnProfile ? { email: found.email } : {}),
  };
}

/**
 * Update the signed-in user's own profile (Display Name and Bio) with strict input sanitization
 */
export function updateUserProfile(input: {
  username: string;
  displayName: string;
  bio: string;
}): AuthUser {
  const cleanDisplayName = validateDisplayName(input.displayName);
  const cleanBio = validateBio(input.bio);

  const users = loadRegisteredUsers();
  const found = users.find((u) => u.username.toLowerCase() === input.username.toLowerCase());
  if (!found) {
    throw new Error('User account not found.');
  }

  const updatedUser: RegisteredUser = {
    ...found,
    displayName: cleanDisplayName,
    bio: cleanBio,
  };

  const updatedList = users.map((u) => (u.id === found.id ? updatedUser : u));
  saveRegisteredUsers(updatedList);

  if (isRealAwsConfigured()) {
    void callAppSyncGraphQL(
      `mutation UpdateProfile($input: UpdateUserProfileInput!) {
        updateUserProfile(input: $input) { id }
      }`,
      {
        input: {
          id: found.id,
          displayName: cleanDisplayName,
          statusMessage: cleanBio,
        },
      }
    );
  }

  const nextAuthUser = toAuthUser(updatedUser);
  saveActiveUser(nextAuthUser);
  return nextAuthUser;
}

/**
 * Step 1 of Signup: Validate Gmail (1 account per Gmail), unique username, password,
 * and send a real 6-digit OTP to the user's Gmail via Amazon Cognito when deployed on AWS.
 */
export async function initiateGmailSignup(input: {
  email: string;
  username: string;
  password: string;
  displayName?: string;
}): Promise<{
  otpCode: string | null;
  email: string;
  username: string;
  delivery: 'AWS_EMAIL' | 'LOCAL';
}> {
  const cleanEmail = validateGmail(input.email);
  const cleanUsername = validateUsername(input.username);
  const cleanPassword = validatePassword(input.password);
  const cleanDisplayName = input.displayName?.trim()
    ? validateDisplayName(input.displayName)
    : cleanUsername;

  const users = loadRegisteredUsers();

  // Strictly enforce only one account linked to one Gmail
  if (users.some((u) => u.email.toLowerCase() === cleanEmail)) {
    throw new Error('An account is already linked to this Gmail address.');
  }

  if (users.some((u) => u.username.toLowerCase() === cleanUsername)) {
    throw new Error('This username is already taken. Please choose another.');
  }

  // Real AWS Amazon Cognito SignUp -> sends real 6-digit OTP email directly to user's Gmail inbox
  if (isRealAwsConfigured()) {
    await callCognitoPublicApi('SignUp', {
      ClientId: amplifyOutputs.auth.user_pool_client_id,
      Username: cleanEmail,
      Password: cleanPassword,
      UserAttributes: [
        { Name: 'email', Value: cleanEmail },
        { Name: 'preferred_username', Value: cleanUsername },
        { Name: 'name', Value: cleanDisplayName },
      ],
    });

    inMemoryPendingPassword = cleanPassword;
    const pending: PendingOtpSignup = {
      username: cleanUsername,
      email: cleanEmail,
      passwordHash: '',
      displayName: cleanDisplayName,
      otpCode: 'AWS_COGNITO_MANAGED',
      expiresAt: Date.now() + 1000 * 60 * 15,
    };
    setStoreItem(STORAGE_KEYS.PENDING_OTP, JSON.stringify(pending));

    return { otpCode: null, email: cleanEmail, username: cleanUsername, delivery: 'AWS_EMAIL' };
  }

  const otpCode = String(Math.floor(100000 + Math.random() * 900000));
  const pending: PendingOtpSignup = {
    username: cleanUsername,
    email: cleanEmail,
    passwordHash: cleanPassword,
    displayName: cleanDisplayName,
    otpCode,
    expiresAt: Date.now() + 1000 * 60 * 10,
  };

  setStoreItem(STORAGE_KEYS.PENDING_OTP, JSON.stringify(pending));

  appendCloudWatchLog({
    level: 'INFO',
    service: 'cognito-post-confirmation',
    message: `Cognito SignUp initiated for ${cleanEmail} (@${cleanUsername}) — OTP sent`,
    metadata: { email: cleanEmail, username: cleanUsername },
  });

  return { otpCode, email: cleanEmail, username: cleanUsername, delivery: 'LOCAL' };
}

/**
 * Step 2 of Signup: Verify 6-digit OTP (via real Amazon Cognito ConfirmSignUp on AWS)
 * and trigger Post-Confirmation default 'Users' group assignment.
 */
export async function verifySignupOtp(input: {
  email: string;
  otpCode: string;
}): Promise<AuthUser> {
  const cleanEmail = validateGmail(input.email);
  const cleanOtp = input.otpCode.trim();
  if (!/^\d{6}$/.test(cleanOtp)) {
    throw new Error('OTP must be a 6-digit number.');
  }

  const raw = getStoreItem(STORAGE_KEYS.PENDING_OTP);
  if (!raw) {
    throw new Error('No pending signup found. Please start signup again.');
  }

  const pending: PendingOtpSignup = JSON.parse(raw);
  if (pending.email.toLowerCase() !== cleanEmail) {
    throw new Error('Email mismatch for OTP verification.');
  }

  let assignedGroups: CognitoGroup[] = ['Users'];

  if (isRealAwsConfigured()) {
    // Verify the real 6-digit OTP sent to the user's Gmail -> triggers Post-Confirmation Lambda
    await callCognitoPublicApi('ConfirmSignUp', {
      ClientId: amplifyOutputs.auth.user_pool_client_id,
      Username: cleanEmail,
      ConfirmationCode: cleanOtp,
    });

    // Sign the newly confirmed user in to retrieve Cognito JWT tokens & group claims
    const tempPassword = inMemoryPendingPassword;
    inMemoryPendingPassword = null;
    if (tempPassword) {
      const authResp = await callCognitoPublicApi<{
        AuthenticationResult?: { IdToken?: string; AccessToken?: string; RefreshToken?: string };
      }>('InitiateAuth', {
        AuthFlow: 'USER_PASSWORD_AUTH',
        ClientId: amplifyOutputs.auth.user_pool_client_id,
        AuthParameters: {
          USERNAME: cleanEmail,
          PASSWORD: tempPassword,
        },
      });

      const idToken = authResp.AuthenticationResult?.IdToken;
      const refreshToken = authResp.AuthenticationResult?.RefreshToken;
      if (refreshToken) {
        setStoreItem('cognito_refresh_token', refreshToken);
      }
      if (idToken) {
        setStoreItem('cognito_id_token', idToken);
        const claims = decodeJwtPayload(idToken);
        const rawGroups = claims['cognito:groups'];
        if (Array.isArray(rawGroups) && rawGroups.length > 0) {
          assignedGroups = rawGroups.map((g) => String(g) as CognitoGroup);
        }
      }
    }
  } else {
    if (Date.now() > pending.expiresAt) {
      throw new Error('OTP has expired. Please request a new code.');
    }

    if (pending.otpCode !== cleanOtp) {
      throw new Error('Invalid OTP verification code.');
    }
  }

  const users = loadRegisteredUsers();
  if (users.some((u) => u.email.toLowerCase() === pending.email)) {
    throw new Error('An account is already linked to this Gmail address.');
  }

  const newUser: RegisteredUser = {
    id: `usr-${Date.now()}`,
    username: pending.username,
    email: pending.email,
    passwordHash: isRealAwsConfigured() ? '' : pending.passwordHash,
    displayName: pending.displayName,
    bio: '',
    groups: assignedGroups,
    verified: true,
    createdAt: new Date().toISOString(),
  };

  const updatedUsers = [...users, newUser];
  saveRegisteredUsers(updatedUsers);
  removeStoreItem(STORAGE_KEYS.PENDING_OTP);

  appendCloudWatchLog({
    level: 'INFO',
    service: 'cognito-post-confirmation',
    message: `OTP verified for ${newUser.email}. Post-Confirmation Lambda assigned user @${newUser.username} to [${assignedGroups.join(', ')}]`,
    metadata: { username: newUser.username, email: newUser.email, assignedGroups },
  });

  const authUser = toAuthUser(newUser);
  saveActiveUser(authUser);

  // Persist UserProfile to AWS AppSync (DynamoDB) so other users can search & find this user
  if (isRealAwsConfigured()) {
    await ensureUserProfileInCloud(authUser);
    await syncAllDataFromAwsCloud();
  }

  return authUser;
}

/**
 * Sign in with Username (or Gmail) and Password (via real Amazon Cognito InitiateAuth when deployed)
 */
export async function signInWithUsernamePassword(input: {
  username: string;
  password: string;
}): Promise<AuthUser> {
  const rawIdentifier = input.username.trim().toLowerCase().replace(/^@/, '');
  const cleanPassword = validatePassword(input.password);
  const users = loadRegisteredUsers();

  const isEmailInput = rawIdentifier.includes('@');
  const cleanUsername = isEmailInput ? rawIdentifier : validateUsername(rawIdentifier);
  const found = users.find((u) =>
    isEmailInput
      ? u.email.toLowerCase() === rawIdentifier
      : u.username.toLowerCase() === cleanUsername
  );

  if (isRealAwsConfigured()) {
    const cognitoLoginEmail = found ? found.email : isEmailInput ? rawIdentifier : null;
    if (!cognitoLoginEmail) {
      throw new Error('Username not found on this device. You can also sign in with your Gmail.');
    }

    const authResp = await callCognitoPublicApi<{
      AuthenticationResult?: { IdToken?: string; RefreshToken?: string };
    }>('InitiateAuth', {
      AuthFlow: 'USER_PASSWORD_AUTH',
      ClientId: amplifyOutputs.auth.user_pool_client_id,
      AuthParameters: {
        USERNAME: cognitoLoginEmail,
        PASSWORD: cleanPassword,
      },
    });

    const idToken = authResp.AuthenticationResult?.IdToken;
    const refreshToken = authResp.AuthenticationResult?.RefreshToken;
    if (refreshToken) {
      setStoreItem('cognito_refresh_token', refreshToken);
    }
    let groups: CognitoGroup[] = found?.groups || ['Users'];
    let resolvedUsername = found?.username || cognitoLoginEmail.split('@')[0];
    let resolvedDisplayName = found?.displayName || resolvedUsername;

    if (idToken) {
      setStoreItem('cognito_id_token', idToken);
      const claims = decodeJwtPayload(idToken);
      if (Array.isArray(claims['cognito:groups'])) {
        groups = (claims['cognito:groups'] as string[]).map((g) => g as CognitoGroup);
      }
      if (typeof claims['preferred_username'] === 'string') {
        resolvedUsername = claims['preferred_username'];
      }
      if (typeof claims['name'] === 'string') {
        resolvedDisplayName = claims['name'];
      }
    }

    const authUser: AuthUser = {
      id: found?.id || `usr-${Date.now()}`,
      username: resolvedUsername,
      email: cognitoLoginEmail,
      displayName: resolvedDisplayName,
      bio: found?.bio || '',
      avatarUrl: '',
      groups,
      createdAt: found?.createdAt || new Date().toISOString(),
      authProvider: 'Google (Amazon Cognito)',
    };
    saveActiveUser(authUser);
    await ensureUserProfileInCloud(authUser);
    await syncAllDataFromAwsCloud();
    return authUser;
  }

  if (!found || found.passwordHash !== cleanPassword) {
    throw new Error('Invalid username or password.');
  }

  const authUser = toAuthUser(found);
  saveActiveUser(authUser);

  appendCloudWatchLog({
    level: 'INFO',
    service: 'cognito-post-confirmation',
    message: `User @${found.username} signed in via Cognito`,
    metadata: { username: found.username, groups: found.groups },
  });

  return authUser;
}

/**
 * Search registered users by username (sanitized)
 */
export function searchUsersByUsername(query: string, excludeUsername?: string): RegisteredUser[] {
  const q = validateSearchQuery(query).trim().toLowerCase().replace(/^@/, '');
  const users = loadRegisteredUsers();
  return users.filter((u) => {
    if (excludeUsername && u.username.toLowerCase() === excludeUsername.toLowerCase()) {
      return false;
    }
    if (!q) return true;
    return u.username.toLowerCase().includes(q) || u.displayName.toLowerCase().includes(q);
  });
}

export function loadLocalConversations(): ConversationItem[] {
  const raw = getStoreItem(STORAGE_KEYS.CONVERSATIONS);
  if (raw) {
    try {
      return JSON.parse(raw);
    } catch {
      // ignore
    }
  }
  // Never seed fake test conversations in live AWS mode
  return isRealAwsConfigured() ? [] : INITIAL_CONVERSATIONS;
}

export function saveLocalConversations(items: ConversationItem[]): void {
  setStoreItem(STORAGE_KEYS.CONVERSATIONS, JSON.stringify(items));
}

export function getVisibleConversationsForUser(
  allConversations: ConversationItem[],
  username: string
): ConversationItem[] {
  const u = username.toLowerCase();
  return allConversations.filter((c) => c.participantUsernames.some((p) => p.toLowerCase() === u));
}

export function getOrCreateDirectConversation(
  currentUser: AuthUser,
  targetUser: RegisteredUser
): { conversation: ConversationItem; allConversations: ConversationItem[] } {
  const all = loadLocalConversations();
  const existing = all.find(
    (c) =>
      c.type === 'DIRECT' &&
      c.participantUsernames.includes(currentUser.username) &&
      c.participantUsernames.includes(targetUser.username)
  );

  if (existing) {
    return { conversation: existing, allConversations: all };
  }

  const created: ConversationItem = {
    id: `conv-dm-${Date.now()}`,
    name: targetUser.username,
    type: 'DIRECT',
    participantUsernames: [currentUser.username, targetUser.username],
    participantEmails: [currentUser.email, targetUser.email],
    createdByUsername: currentUser.username,
    createdByEmail: currentUser.email,
    lastMessagePreview: 'No messages yet',
    lastMessageAt: new Date().toISOString(),
  };

  const updated = [created, ...all];
  saveLocalConversations(updated);

  if (isRealAwsConfigured()) {
    void callAppSyncGraphQL(
      `mutation CreateConversation($input: CreateConversationInput!) {
        createConversation(input: $input) { id }
      }`,
      {
        input: {
          id: created.id,
          name: created.name,
          type: 'DIRECT',
          participantUsernames: created.participantUsernames,
          participantEmails: created.participantEmails,
          createdByUsername: created.createdByUsername,
          createdByEmail: created.createdByEmail,
          lastMessagePreview: created.lastMessagePreview,
          lastMessageAt: created.lastMessageAt,
        },
      }
    );
  }

  return { conversation: created, allConversations: updated };
}

export function createCommunityConversation(input: {
  name: string;
  visibility: CommunityVisibility;
  creator: AuthUser;
  memberUsernames: string[];
}): { conversation: ConversationItem; allConversations: ConversationItem[] } {
  const cleanName = validateCommunityName(input.name);

  const allUsers = loadRegisteredUsers();
  const uniqueUsernames = Array.from(
    new Set([
      input.creator.username.toLowerCase(),
      ...input.memberUsernames.map((u) => u.trim().toLowerCase()).filter(Boolean),
    ])
  );

  const memberEmails = uniqueUsernames.map((uname) => {
    const found = allUsers.find((u) => u.username.toLowerCase() === uname);
    return found ? found.email : `${uname}@gmail.com`;
  });

  const created: ConversationItem = {
    id: `conv-comm-${Date.now()}`,
    name: cleanName,
    type: 'COMMUNITY',
    visibility: input.visibility,
    description:
      input.visibility === 'PUBLIC'
        ? 'Public community — anyone can search and join'
        : 'Private community — only creator can add members',
    participantUsernames: uniqueUsernames,
    participantEmails: memberEmails,
    createdByUsername: input.creator.username,
    createdByEmail: input.creator.email,
    lastMessagePreview: `Created by @${input.creator.username}`,
    lastMessageAt: new Date().toISOString(),
  };

  const all = loadLocalConversations();
  const updated = [created, ...all];
  saveLocalConversations(updated);

  if (isRealAwsConfigured()) {
    void callAppSyncGraphQL(
      `mutation CreateCommunity($input: CreateConversationInput!) {
        createConversation(input: $input) { id }
      }`,
      {
        input: {
          id: created.id,
          name: created.name,
          type: 'COMMUNITY',
          visibility: created.visibility,
          description: created.description,
          participantUsernames: created.participantUsernames,
          participantEmails: created.participantEmails,
          createdByUsername: created.createdByUsername,
          createdByEmail: created.createdByEmail,
          lastMessagePreview: created.lastMessagePreview,
          lastMessageAt: created.lastMessageAt,
        },
      }
    );
  }

  return { conversation: created, allConversations: updated };
}

export function addMemberToCommunity(input: {
  conversationId: string;
  actorUsername: string;
  targetUsername: string;
}): ConversationItem[] {
  const all = loadLocalConversations();
  const targetConv = all.find((c) => c.id === input.conversationId);
  if (!targetConv || targetConv.type !== 'COMMUNITY') {
    throw new Error('Community not found.');
  }

  if (targetConv.createdByUsername.toLowerCase() !== input.actorUsername.toLowerCase()) {
    throw new Error('Only the creator of this community can add members.');
  }

  const cleanTarget = validateUsername(input.targetUsername);
  const allUsers = loadRegisteredUsers();
  const foundUser = allUsers.find((u) => u.username.toLowerCase() === cleanTarget);
  if (!foundUser) {
    throw new Error(`User @${cleanTarget} not found.`);
  }

  if (
    targetConv.participantUsernames.some(
      (u) => u.toLowerCase() === foundUser.username.toLowerCase()
    )
  ) {
    throw new Error(`@${foundUser.username} is already a member.`);
  }

  const updated = all.map((c) =>
    c.id === targetConv.id
      ? {
          ...c,
          participantUsernames: [...c.participantUsernames, foundUser.username],
          participantEmails: [...c.participantEmails, foundUser.email],
        }
      : c
  );

  saveLocalConversations(updated);
  const changed = updated.find((c) => c.id === targetConv.id);
  if (isRealAwsConfigured() && changed) {
    void callAppSyncGraphQL(
      `mutation UpdateCommunityMembers($input: UpdateConversationInput!) {
        updateConversation(input: $input) { id }
      }`,
      {
        input: {
          id: changed.id,
          participantUsernames: changed.participantUsernames,
          participantEmails: changed.participantEmails,
        },
      }
    );
  }
  return updated;
}

export function searchPublicCommunities(query: string): ConversationItem[] {
  const q = validateSearchQuery(query).trim().toLowerCase();
  const all = loadLocalConversations();
  return all.filter((c) => {
    if (c.type !== 'COMMUNITY' || c.visibility !== 'PUBLIC') return false;
    if (!q) return true;
    return c.name.toLowerCase().includes(q);
  });
}

export function joinPublicCommunity(input: {
  conversationId: string;
  user: AuthUser;
}): ConversationItem[] {
  const all = loadLocalConversations();
  const target = all.find((c) => c.id === input.conversationId);
  if (!target || target.type !== 'COMMUNITY') {
    throw new Error('Community not found.');
  }
  if (target.visibility !== 'PUBLIC') {
    throw new Error('This community is private. Only the creator can add members.');
  }

  if (
    target.participantUsernames.some((u) => u.toLowerCase() === input.user.username.toLowerCase())
  ) {
    return all;
  }

  const updated = all.map((c) =>
    c.id === target.id
      ? {
          ...c,
          participantUsernames: [...c.participantUsernames, input.user.username],
          participantEmails: [...c.participantEmails, input.user.email],
        }
      : c
  );

  saveLocalConversations(updated);
  const changed = updated.find((c) => c.id === target.id);
  if (isRealAwsConfigured() && changed) {
    void callAppSyncGraphQL(
      `mutation JoinPublicCommunity($input: UpdateConversationInput!) {
        updateConversation(input: $input) { id }
      }`,
      {
        input: {
          id: changed.id,
          participantUsernames: changed.participantUsernames,
          participantEmails: changed.participantEmails,
        },
      }
    );
  }
  return updated;
}

export function loadLocalMessages(): MessageItem[] {
  const raw = getStoreItem(STORAGE_KEYS.MESSAGES);
  if (raw) {
    try {
      return JSON.parse(raw);
    } catch {
      // ignore
    }
  }
  // Never seed fake test messages in live AWS mode
  return isRealAwsConfigured() ? [] : INITIAL_MESSAGES;
}

export function saveLocalMessages(items: MessageItem[]): void {
  setStoreItem(STORAGE_KEYS.MESSAGES, JSON.stringify(items));
}

/**
 * Mark incoming messages in a conversation as SEEN when opened by another participant
 */
export function markConversationMessagesAsSeen(
  conversationId: string,
  viewerUsername: string,
  currentMessages: MessageItem[]
): MessageItem[] {
  const viewer = viewerUsername.toLowerCase();
  let changed = false;

  const updated = currentMessages.map((msg) => {
    if (msg.conversationId !== conversationId) return msg;
    if (msg.senderUsername.toLowerCase() === viewer) return msg;

    const seenList = msg.seenByUsernames || [msg.senderUsername];
    const alreadySeen = seenList.some((u) => u.toLowerCase() === viewer);
    if (!alreadySeen || msg.status !== 'SEEN') {
      changed = true;
      return {
        ...msg,
        status: 'SEEN' as const,
        seenByUsernames: alreadySeen ? seenList : [...seenList, viewerUsername],
      };
    }
    return msg;
  });

  if (changed) {
    saveLocalMessages(updated);
  }
  return updated;
}

/**
 * Enforce sliding-window rate limit: max 10 text/image/file shares per minute per user
 */
export function enforceUserShareRateLimit(username: string): void {
  const key = `${STORAGE_KEYS.RATE_LIMIT}_${username.toLowerCase()}`;
  const raw = getStoreItem(key);
  let timestamps: number[] = [];
  if (raw) {
    try {
      timestamps = JSON.parse(raw);
    } catch {
      timestamps = [];
    }
  }

  const result = checkAndRecordShareRateLimit(timestamps);
  if (!result.allowed) {
    throw new Error(
      `Rate limit reached: max 10 messages/files per minute. Please wait ${result.retryAfterSeconds}s.`
    );
  }

  setStoreItem(key, JSON.stringify(result.updatedTimestamps));
}

export function loadCloudWatchLogs(): CloudWatchLogEntry[] {
  const raw = getStoreItem(STORAGE_KEYS.LOGS);
  if (raw) {
    try {
      return JSON.parse(raw);
    } catch {
      // ignore
    }
  }
  return INITIAL_LOGS;
}

export function appendCloudWatchLog(
  entry: Omit<CloudWatchLogEntry, 'id' | 'timestamp'>
): CloudWatchLogEntry[] {
  const current = loadCloudWatchLogs();
  const next: CloudWatchLogEntry = {
    ...entry,
    id: `cw-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    timestamp: new Date().toISOString(),
  };
  const updated = [next, ...current].slice(0, 60);
  setStoreItem(STORAGE_KEYS.LOGS, JSON.stringify(updated));
  return updated;
}

export async function triggerGoogleSignIn(): Promise<void> {
  if (isRealAwsConfigured()) {
    const domain = amplifyOutputs.auth.oauth.domain;
    const clientId = amplifyOutputs.auth.user_pool_client_id;
    const redirectUri = encodeURIComponent(
      getMatchingRedirectUri(amplifyOutputs.auth.oauth.redirect_sign_in_uri)
    );
    const oauthUrl = `https://${domain}/oauth2/authorize?identity_provider=Google&redirect_uri=${redirectUri}&response_type=code&client_id=${clientId}&scope=email+openid+profile`;
    window.location.assign(oauthUrl);
  }
}

export async function triggerCognitoSignOut(): Promise<void> {
  inMemoryPendingPassword = null;
  saveActiveUser(null);
  removeStoreItem('cognito_id_token');
  removeStoreItem('cognito_refresh_token');
  removeStoreItem(STORAGE_KEYS.PENDING_OTP);
  // Keep user cleanly on the current app origin without redirecting to localhost:5173
}

/**
 * Requirement 4 + Security: Strictly enforces file/image size < 5 MB and safe extensions
 */
export async function uploadAttachmentToS3(
  file: File,
  userEmail: string
): Promise<{
  s3Key: string;
  previewUrl: string;
  attachmentType: AttachmentType;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
}> {
  validateFileUpload(file);

  const isImage =
    file.type.startsWith('image/') || /\.(png|jpe?g|gif|webp|bmp|svg)$/i.test(file.name);
  const contentType = file.type || (isImage ? 'image/jpeg' : 'application/octet-stream');
  const sanitizedName = file.name.replace(/[^a-zA-Z0-9._-]/g, '_');

  // Real AWS Amazon S3 upload via Cognito-protected presigned PUT URL
  if (isRealAwsConfigured()) {
    const baseUrl = getRestApiBaseUrl();
    const idToken = await getValidCognitoIdToken();
    if (baseUrl && !baseUrl.includes('example.execute-api') && idToken) {
      const presignRes = await fetch(`${baseUrl}/api/media/upload-url`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: idToken,
        },
        body: JSON.stringify({
          bucketName: amplifyOutputs.storage?.bucket_name || '',
          fileName: sanitizedName,
          contentType,
          sizeBytes: file.size,
        }),
      });

      if (!presignRes.ok) {
        const errBody = (await presignRes.json().catch(() => ({}))) as { error?: string };
        throw new Error(errBody.error || 'Failed to get Amazon S3 upload URL.');
      }

      const { s3Key, uploadUrl, viewUrl } = (await presignRes.json()) as {
        s3Key: string;
        uploadUrl: string;
        viewUrl: string;
      };

      const putRes = await fetch(uploadUrl, {
        method: 'PUT',
        headers: {
          'Content-Type': contentType,
        },
        body: file,
      });

      if (!putRes.ok) {
        throw new Error(`Failed to upload file to Amazon S3 (HTTP ${putRes.status}).`);
      }

      s3SignedUrlCache.set(s3Key, { url: viewUrl, expiresAt: Date.now() + 45 * 60 * 1000 });

      return {
        s3Key,
        previewUrl: viewUrl,
        attachmentType: isImage ? 'IMAGE' : 'FILE',
        fileName: sanitizedName,
        mimeType: contentType,
        sizeBytes: file.size,
      };
    }
  }

  const folder = isImage ? 'media/images' : 'media/files';
  const s3Key = `${folder}/${Date.now()}-${sanitizedName}`;

  const previewUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error('Failed to read local file'));
    reader.readAsDataURL(file);
  });

  appendCloudWatchLog({
    level: 'INFO',
    service: 's3-storage',
    message: `S3 PutObject (${isImage ? 'IMAGE' : 'FILE'}) stored at ${s3Key}`,
    metadata: {
      bucket: amplifyOutputs.storage.bucket_name,
      s3Key,
      contentType,
      sizeBytes: file.size,
      uploadedBy: userEmail,
    },
  });

  return {
    s3Key,
    previewUrl,
    attachmentType: isImage ? 'IMAGE' : 'FILE',
    fileName: sanitizedName,
    mimeType: contentType,
    sizeBytes: file.size,
  };
}

/**
 * Create GraphQL Message with 2000-char limit, injection blocking, rate-limiting (10/min), and SENT->DELIVERED status
 */
export async function createGraphqlMessage(input: {
  conversationId: string;
  senderUsername: string;
  senderEmail: string;
  senderName: string;
  senderGroup: CognitoGroup;
  content: string;
  attachmentType: AttachmentType;
  attachmentS3Key?: string;
  attachmentUrl?: string;
  attachmentFileName?: string;
  attachmentMimeType?: string;
  attachmentSizeBytes?: number;
}): Promise<MessageItem> {
  const safeContent = validateMessageText(input.content);
  enforceUserShareRateLimit(input.senderUsername);

  const msgId = `msg-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const nowIso = new Date().toISOString();

  if (isRealAwsConfigured()) {
    // Only send fields defined in the AppSync Message schema (omit local-only attachmentUrl)
    const graphQlInput: Record<string, unknown> = {
      id: msgId,
      conversationId: input.conversationId,
      senderUsername: input.senderUsername,
      senderEmail: input.senderEmail,
      senderName: input.senderName,
      senderGroup: input.senderGroup,
      content: safeContent,
      attachmentType: input.attachmentType,
      status: 'DELIVERED',
      seenByUsernames: [input.senderUsername],
    };
    if (input.attachmentS3Key) graphQlInput.attachmentS3Key = input.attachmentS3Key;
    if (input.attachmentFileName) graphQlInput.attachmentFileName = input.attachmentFileName;
    if (input.attachmentMimeType) graphQlInput.attachmentMimeType = input.attachmentMimeType;
    if (typeof input.attachmentSizeBytes === 'number') {
      graphQlInput.attachmentSizeBytes = input.attachmentSizeBytes;
    }

    await callAppSyncGraphQL(
      `mutation CreateMessage($input: CreateMessageInput!) {
        createMessage(input: $input) {
          id conversationId senderUsername senderEmail senderName senderGroup content attachmentType attachmentS3Key attachmentFileName attachmentMimeType attachmentSizeBytes status createdAt
        }
      }`,
      { input: graphQlInput }
    );

    const previewLabel =
      safeContent ||
      (input.attachmentType === 'IMAGE'
        ? 'Sent a photo'
        : `Sent a file: ${input.attachmentFileName || 'attachment'}`);

    void callAppSyncGraphQL(
      `mutation UpdateConversationPreview($input: UpdateConversationInput!) {
        updateConversation(input: $input) { id }
      }`,
      {
        input: {
          id: input.conversationId,
          lastMessagePreview: previewLabel.slice(0, 120),
          lastMessageAt: nowIso,
        },
      }
    );
  }

  const newMsg: MessageItem = {
    id: msgId,
    conversationId: input.conversationId,
    senderUsername: input.senderUsername,
    senderEmail: input.senderEmail,
    senderName: input.senderName,
    senderGroup: input.senderGroup,
    content: safeContent,
    attachmentType: input.attachmentType,
    attachmentS3Key: input.attachmentS3Key,
    attachmentUrl: input.attachmentUrl,
    attachmentFileName: input.attachmentFileName,
    attachmentMimeType: input.attachmentMimeType,
    attachmentSizeBytes: input.attachmentSizeBytes,
    status: 'DELIVERED',
    seenByUsernames: [input.senderUsername],
    createdAt: nowIso,
  };

  appendCloudWatchLog({
    level: 'INFO',
    service: 'appsync-graphql',
    message: 'AppSync GraphQL Mutation: createMessage executed with Cognito User Pool token',
    metadata: {
      conversationId: input.conversationId,
      senderUsername: input.senderUsername,
      cognitoGroup: input.senderGroup,
      attachmentType: input.attachmentType,
    },
  });

  return newMsg;
}

export async function invokeRestApiStats(currentUser: AuthUser): Promise<RestApiStatsResponse> {
  const restEndpoint =
    amplifyOutputs?.custom?.REST?.CloudChatRestApi?.endpoint ||
    'https://example.execute-api.us-east-1.amazonaws.com/prod/';

  if (isRealAwsConfigured() && !restEndpoint.includes('example.execute-api')) {
    const idToken = (await getValidCognitoIdToken()) || '';

    const res = await fetch(`${restEndpoint.replace(/\/$/, '')}/api/stats`, {
      method: 'GET',
      headers: {
        Authorization: idToken,
      },
    });
    if (!res.ok) {
      throw new Error(`REST API returned HTTP ${res.status}`);
    }
    return (await res.json()) as RestApiStatsResponse;
  }

  const payload: RestApiStatsResponse = {
    service: 'CloudChat Serverless REST API (API Gateway + Lambda)',
    authenticatedUser: {
      email: currentUser.email,
      groups: currentUser.groups,
      isAdmin: currentUser.groups.includes('Admins'),
    },
    platformMetrics: {
      s3BucketStatus: 'HEALTHY',
      appSyncGraphqlStatus: 'HEALTHY',
      cognitoUserPoolStatus: 'ACTIVE',
      cloudWatchMonitoring: 'ENABLED',
    },
    executionLatencyMs: 14,
    timestamp: new Date().toISOString(),
  };

  appendCloudWatchLog({
    level: 'INFO',
    service: 'cloudchat-rest-api',
    message: 'GET /api/stats authorized by CognitoUserPoolsAuthorizer (200 OK)',
    metadata: {
      userEmail: currentUser.email,
      groups: currentUser.groups,
      latencyMs: payload.executionLatencyMs,
    },
  });

  return payload;
}

export async function invokeRestApiModeration(
  currentUser: AuthUser,
  action: 'AUDIT_MESSAGE' | 'DELETE_GLOBAL',
  targetId: string
): Promise<{ ok: boolean; status: number; message: string }> {
  if (action === 'DELETE_GLOBAL' && !currentUser.groups.includes('Admins')) {
    return {
      ok: false,
      status: 403,
      message:
        'HTTP 403 Forbidden: Only members of the "Admins" Cognito group can delete messages globally.',
    };
  }

  return {
    ok: true,
    status: 200,
    message: `HTTP 200 OK: ${action} on ${targetId} executed by ${currentUser.email}`,
  };
}

// ============================================================================
// Admin Dashboard Operations (Strictly enforced for 'Admins' Cognito Group)
// ============================================================================
function assertIsAdmin(actor: AuthUser): void {
  if (!actor.groups.includes('Admins')) {
    throw new Error('Forbidden (403): Admin privileges are required for this action.');
  }
}

export function adminDeleteUser(input: { actor: AuthUser; targetUsername: string }): {
  users: RegisteredUser[];
  conversations: ConversationItem[];
  messages: MessageItem[];
} {
  assertIsAdmin(input.actor);

  const target = input.targetUsername.trim().toLowerCase();
  if (target === input.actor.username.toLowerCase()) {
    throw new Error('You cannot delete your own admin account.');
  }

  const users = loadRegisteredUsers();
  const targetUserObj = users.find((u) => u.username.toLowerCase() === target);
  if (!targetUserObj) {
    throw new Error(`User @${target} not found.`);
  }

  const updatedUsers = users.filter((u) => u.username.toLowerCase() !== target);
  saveRegisteredUsers(updatedUsers);

  if (isRealAwsConfigured()) {
    if (!targetUserObj.id.startsWith('backfill-')) {
      void callAppSyncGraphQL(
        `mutation DeleteUserProfile($input: DeleteUserProfileInput!) {
          deleteUserProfile(input: $input) { id }
        }`,
        { input: { id: targetUserObj.id } }
      );
    }

    const baseUrl = getRestApiBaseUrl();
    const cognitoUsername = targetUserObj.cognitoUsername || targetUserObj.email;
    if (baseUrl && !baseUrl.includes('example.execute-api') && cognitoUsername) {
      void getValidCognitoIdToken().then((token) => {
        if (!token) return;
        return fetch(`${baseUrl}/api/users/delete`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: token,
          },
          body: JSON.stringify({ cognitoUsername }),
        });
      });
    }
  }

  const conversations = loadLocalConversations();
  const updatedConversations = conversations
    .filter(
      (c) =>
        !(c.type === 'DIRECT' && c.participantUsernames.some((p) => p.toLowerCase() === target))
    )
    .map((c) => ({
      ...c,
      participantUsernames: c.participantUsernames.filter((p) => p.toLowerCase() !== target),
    }));
  saveLocalConversations(updatedConversations);

  const validConvIds = new Set(updatedConversations.map((c) => c.id));
  const messages = loadLocalMessages();
  const updatedMessages = messages.filter(
    (m) => validConvIds.has(m.conversationId) && m.senderUsername.toLowerCase() !== target
  );
  saveLocalMessages(updatedMessages);

  appendCloudWatchLog({
    level: 'WARN',
    service: 'cloudchat-rest-api',
    message: `Admin @${input.actor.username} deleted user @${target}`,
    metadata: { admin: input.actor.username, deletedUser: target },
  });

  return {
    users: updatedUsers,
    conversations: updatedConversations,
    messages: updatedMessages,
  };
}

export function adminToggleUserRole(input: {
  actor: AuthUser;
  targetUsername: string;
}): RegisteredUser[] {
  assertIsAdmin(input.actor);

  const target = input.targetUsername.trim().toLowerCase();
  if (target === input.actor.username.toLowerCase()) {
    throw new Error('You cannot change your own admin role.');
  }

  const users = loadRegisteredUsers();
  const found = users.find((u) => u.username.toLowerCase() === target);
  if (!found) {
    throw new Error(`User @${target} not found.`);
  }

  const isTargetAdmin = found.groups.includes('Admins');
  const nextGroups: CognitoGroup[] = isTargetAdmin ? ['Users'] : ['Admins', 'Users'];

  const updatedUsers = users.map((u) => (u.id === found.id ? { ...u, groups: nextGroups } : u));
  saveRegisteredUsers(updatedUsers);

  if (isRealAwsConfigured()) {
    const baseUrl = getRestApiBaseUrl();
    const cognitoUsername = found.cognitoUsername || found.email;
    if (baseUrl && !baseUrl.includes('example.execute-api') && cognitoUsername) {
      void getValidCognitoIdToken().then((token) => {
        if (!token) return;
        return fetch(`${baseUrl}/api/users/role`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: token,
          },
          body: JSON.stringify({ cognitoUsername, makeAdmin: !isTargetAdmin }),
        });
      });
    }
  }

  appendCloudWatchLog({
    level: 'INFO',
    service: 'cloudchat-rest-api',
    message: `Admin @${input.actor.username} updated @${target} groups to [${nextGroups.join(', ')}]`,
    metadata: { admin: input.actor.username, targetUser: target, nextGroups },
  });

  return updatedUsers;
}

export function deleteMessageFromCloud(messageId: string): void {
  if (!isRealAwsConfigured()) return;
  void callAppSyncGraphQL(
    `mutation DeleteMessage($input: DeleteMessageInput!) {
      deleteMessage(input: $input) { id }
    }`,
    { input: { id: messageId } }
  );
}

export function adminDeleteCommunity(input: { actor: AuthUser; conversationId: string }): {
  conversations: ConversationItem[];
  messages: MessageItem[];
} {
  assertIsAdmin(input.actor);

  const conversations = loadLocalConversations();
  const target = conversations.find((c) => c.id === input.conversationId);
  if (!target || target.type !== 'COMMUNITY') {
    throw new Error('Community not found.');
  }

  const updatedConversations = conversations.filter((c) => c.id !== input.conversationId);
  saveLocalConversations(updatedConversations);

  if (isRealAwsConfigured()) {
    void callAppSyncGraphQL(
      `mutation DeleteConversation($input: DeleteConversationInput!) {
        deleteConversation(input: $input) { id }
      }`,
      { input: { id: input.conversationId } }
    );
  }

  const messages = loadLocalMessages();
  const updatedMessages = messages.filter((m) => m.conversationId !== input.conversationId);
  saveLocalMessages(updatedMessages);

  appendCloudWatchLog({
    level: 'WARN',
    service: 'cloudchat-rest-api',
    message: `Admin @${input.actor.username} deleted community #${target.name}`,
    metadata: { admin: input.actor.username, deletedCommunity: target.name },
  });

  return {
    conversations: updatedConversations,
    messages: updatedMessages,
  };
}
