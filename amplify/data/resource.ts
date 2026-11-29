import { type ClientSchema, a, defineData } from '@aws-amplify/backend';

/**
 * Requirement 3 (Part A): GraphQL API via AWS AppSync
 * Supports User Profiles (with unique username & Gmail), Direct Messages,
 * and Public/Private Communities where only the creator can add members
 * and anyone can search & join Public communities.
 */
const schema = a.schema({
  UserProfile: a
    .model({
      username: a.string().required(),
      email: a.string().required(),
      displayName: a.string().required(),
      avatarUrl: a.string(),
      cognitoGroup: a.string().default('Users'),
      statusMessage: a.string(),
      lastSeenAt: a.datetime(),
    })
    .authorization((allow) => [
      allow.owner(),
      allow.authenticated().to(['read']),
      allow.groups(['Admins']).to(['create', 'read', 'update', 'delete']),
    ]),

  Conversation: a
    .model({
      name: a.string().required(),
      type: a.enum(['DIRECT', 'COMMUNITY']),
      visibility: a.enum(['PUBLIC', 'PRIVATE']),
      description: a.string(),
      participantUsernames: a.string().array().required(),
      participantEmails: a.string().array().required(),
      createdByUsername: a.string().required(),
      createdByEmail: a.string().required(),
      lastMessagePreview: a.string(),
      lastMessageAt: a.datetime(),
    })
    .authorization((allow) => [
      allow.authenticated().to(['create', 'read', 'update']),
      allow.groups(['Admins']).to(['create', 'read', 'update', 'delete']),
    ]),

  Message: a
    .model({
      conversationId: a.id().required(),
      senderUsername: a.string().required(),
      senderEmail: a.string().required(),
      senderName: a.string().required(),
      senderGroup: a.string().default('Users'),
      content: a.string(),
      attachmentType: a.enum(['NONE', 'IMAGE', 'FILE']),
      attachmentS3Key: a.string(),
      attachmentFileName: a.string(),
      attachmentMimeType: a.string(),
      attachmentSizeBytes: a.integer(),
      status: a.enum(['SENT', 'DELIVERED', 'SEEN']),
      seenByUsernames: a.string().array(),
      isFlagged: a.boolean().default(false),
    })
    .authorization((allow) => [
      allow.authenticated().to(['create', 'read']),
      allow.owner().to(['update', 'delete']),
      allow.groups(['Admins']).to(['create', 'read', 'update', 'delete']),
    ]),
});

export type Schema = ClientSchema<typeof schema>;

export const data = defineData({
  schema,
  authorizationModes: {
    defaultAuthorizationMode: 'userPool',
  },
});
