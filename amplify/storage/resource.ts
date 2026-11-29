import { defineStorage } from '@aws-amplify/backend';

/**
 * Requirement 4: Amazon S3 Storage
 * Signed-in users can upload and view images (and shared files) in P2P and Group chats.
 * Admins have full read/write/delete moderation permissions across all paths.
 */
export const storage = defineStorage({
  name: 'cloudChatMediaStorage',
  access: (allow) => ({
    'media/images/*': [
      allow.authenticated.to(['read', 'write']),
      allow.groups(['Admins']).to(['read', 'write', 'delete']),
    ],
    'media/files/*': [
      allow.authenticated.to(['read', 'write']),
      allow.groups(['Admins']).to(['read', 'write', 'delete']),
    ],
    'profile-pictures/{entity_id}/*': [
      allow.entity('identity').to(['read', 'write', 'delete']),
      allow.authenticated.to(['read']),
    ],
  }),
});
