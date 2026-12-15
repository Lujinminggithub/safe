export { createImTextAgentRuntime, parseImAgentBootstrap } from './im_text/bootstrap'
import { parseImAgentBootstrap } from './im_text/bootstrap'

const argument = process.argv.find(item => item.startsWith('--im-session-agent='))
if (argument) {
  parseImAgentBootstrap(argument)
  process.title = 'PersonalSafer IM Session Agent'
}
