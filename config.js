rules_version = '2';
service cloud.firestore {
  match /databases/{db}/documents {
    function admin() {
      return request.auth != null
        && request.auth.token.email == 'kyow.kozlov@gmail.com'
        && request.auth.token.email_verified == true;
    }
    function own(uid) { return request.auth != null && request.auth.uid == uid; }

    match /invites/{code} {
      allow create: if admin();
      allow delete: if admin() || (request.auth != null &&
        getAfter(/databases/$(db)/documents/users/$(request.auth.uid)).data.invite == code);
    }
    match /users/{uid} {
      allow get: if own(uid);
      allow create: if own(uid)
        && request.resource.data.invite is string
        && exists(/databases/$(db)/documents/invites/$(request.resource.data.invite))
        && !existsAfter(/databases/$(db)/documents/invites/$(request.resource.data.invite));
      match /pages/{page} {
        allow read, write: if own(uid)
          && (admin() || exists(/databases/$(db)/documents/users/$(uid)));
      }
    }
  }
}