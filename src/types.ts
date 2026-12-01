export type CognitoGroup = 'Users' | 'Admins';

export type ConversationType = 'DIRECT' | 'COMMUNITY';

export type CommunityVisibility = 'PUBLIC' | 'PRIVATE';

export type AttachmentType = 'NONE' | 'IMAGE' | 'FILE';

export type MessageDeliveryStatus = 'SENT' | 'DELIVERED' | 'SEEN';

export interface RegisteredUser {
  id: string;
  cognitoUsername?: string;
  username: string;
  email: string; // strictly 1 account per Gmail
  passwordHash: string;
  displayName: string;
  bio: string;
  groups: CognitoGroup[];
  verified: boolean;
  createdAt: string; // Date of join
}

export interface PublicUserProfile {
  id: string;
  username: string;
  displayName: string;
  bio: string;
  groups: CognitoGroup[];
  createdAt: string; // Date of join
  email?: string; // Shown only when viewing your own profile
}

export interface AuthUser {
  id: string;
  username: string;
  email: string;
  displayName: string;
  bio: string;
  avatarUrl: string;
  groups: CognitoGroup[];
  createdAt: string;
  authProvider: 'Google (Amazon Cognito)' | 'Amazon Cognito Email';
}

export interface ConversationItem {
  id: string;
  name: string;
  type: ConversationType;
  visibility?: CommunityVisibility; // 'PUBLIC' | 'PRIVATE' for COMMUNITY
  description?: string;
  participantUsernames: string[];
  participantEmails: string[];
  createdByUsername: string;
  createdByEmail: string;
  lastMessagePreview?: string;
  lastMessageAt: string;
}

export interface MessageItem {
  id: string;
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
  status: MessageDeliveryStatus;
  seenByUsernames?: string[];
  isFlagged?: boolean;
  createdAt: string;
}

export interface RestApiStatsResponse {
  service: string;
  authenticatedUser: {
    email: string;
    groups: string[];
    isAdmin: boolean;
  };
  platformMetrics: {
    s3BucketStatus: string;
    appSyncGraphqlStatus: string;
    cognitoUserPoolStatus: string;
    cloudWatchMonitoring: string;
  };
  executionLatencyMs: number;
  timestamp: string;
}

export interface CloudWatchLogEntry {
  id: string;
  timestamp: string;
  level: 'INFO' | 'WARN' | 'ERROR';
  service: 'cognito-post-confirmation' | 'cloudchat-rest-api' | 'appsync-graphql' | 's3-storage';
  message: string;
  metadata: Record<string, unknown>;
}
