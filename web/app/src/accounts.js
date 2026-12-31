// The four roles, in the words of My account and Users
const ROLES = { admin: 'Admin', lead: 'Team lead', member: 'Member', viewer: 'Viewer' }
export const roleKey = (a) => (a.admin ? 'admin' : a.role)
export const roleName = (a) => ROLES[roleKey(a)]
export const roleList = (admin = true) => Object.entries(ROLES).filter(([k]) => admin || k !== 'admin')
/** What a role may do, after "Admin: " and the like. As in cmd/berite/routes.go. */
export const ROLE_SAY = {
  admin: 'everything, also new repositories, users, settings and the log.',
  lead: 'what a Member can, and also remove repositories and import SBOMs of new products.',
  member: 'scan again what Berite has scanned before, ignore findings, send them as tickets and ask the AI.',
  viewer: 'read everything and change nothing.',
}
/** What an account is, in a word or two, for the list. */
export const stateText = (a) => (!a.active ? 'Switched off' : a.ci ? 'For CI' : a.has_password ? 'Active' : 'No password yet')
/** The role of an account as POST and PATCH /v1/accounts want it. */
export const asRole = (key) => (key === 'admin' ? { admin: true } : { admin: false, role: key })
