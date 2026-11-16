// Test cases for berite.js.angular-bypass-sanitizer (opengrep --test). AGPL-3.0, see LICENSE.
import { DomSanitizer } from '@angular/platform-browser'

export class SearchResultComponent {
  searchValue: any
  constructor (private readonly sanitizer: DomSanitizer) {}

  show (query: string) {
    // ruleid: berite.js.angular-bypass-sanitizer
    this.searchValue = this.sanitizer.bypassSecurityTrustHtml(query)
    // ruleid: berite.js.angular-bypass-sanitizer
    const u = this.sanitizer.bypassSecurityTrustResourceUrl('https://video.example/' + query)
    // ok: berite.js.angular-bypass-sanitizer
    const logo = this.sanitizer.bypassSecurityTrustHtml('<b>Shop</b>')
    // ok: berite.js.angular-bypass-sanitizer
    const t = this.sanitizer.sanitize(1, query)
    return [u, logo, t]
  }
}
