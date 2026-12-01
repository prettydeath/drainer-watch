import { Component, type ReactNode } from 'react'
import { t } from '@/i18n/core'

/** Keeps one broken section (or a failed lazy chunk) from blanking the whole page. */
export class Boundary extends Component<{ children: ReactNode; what: string }, { error: string | null }> {
  state = { error: null as string | null }
  static getDerivedStateFromError(e: unknown) { return { error: e instanceof Error ? e.message : String(e) } }
  render() {
    if (this.state.error) return <p className="empty">{t('bnd.error', { what: this.props.what, error: this.state.error })}</p>
    return this.props.children
  }
}
