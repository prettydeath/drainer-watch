// Ukrainian for text that data.json carries in English but builds from fixed templates (render.py describe(),
// detector evidence strings). Captured values (addresses, amounts, selectors) are kept verbatim; a string that matches
// no template, or any free text (contract names, page titles), is shown as it is.
import { getLang, t } from './core'

const CONF: Record<string, 'conf.high' | 'conf.medium' | 'conf.low'> = { high: 'conf.high', medium: 'conf.medium', low: 'conf.low' }
export const trConfidence = (c: string) => (CONF[c] ? t(CONF[c]) : c)

const A = '(\\S+?)'                      // an address, token or tx hash (kept as is)
const R = (s: string) => new RegExp('^' + s + '$', 's')
type Rule = [RegExp, (...m: string[]) => string]

const DISPATCH = (kind: string) => ` (диспетчер ${kind}: токен, from, to і сума — параметри виклику)`
export const DETAIL_UK: Rule[] = [
  [R(`its creator ${A} pulled ${A} from ${A} to ${A} through this contract \\((\\S+) dispatcher: token, from, to and amount are call parameters\\)`),
    (_, by, tok, from, to, k) => `його творець ${by} стягнув ${tok} з ${from} на ${to} через цей контракт` + DISPATCH(k)],
  [R(`caller ${A} pulled ${A} from ${A} to ${A} through this contract \\((\\S+) dispatcher: token, from, to and amount are call parameters\\)`),
    (_, by, tok, from, to, k) => `викликач ${by} стягнув ${tok} з ${from} на ${to} через цей контракт` + DISPATCH(k)],
  [R(`caller ${A} pulled ${A} from victim ${A} in (\\d+) txs within (\\d+) s and split it: (.+)`),
    (_, by, tok, v, n, s, split) => `викликач ${by} стягнув ${tok} з потерпілого ${v} (транзакцій: ${n}, протягом ${s} с) і розподілив: ${trSplit(split)}`],
  [R(`one tx pulled ${A} from (\\d+) victim\\(s\\) and split it: (.+)`),
    (_, tok, n, split) => `одна транзакція стягнула ${tok} з потерпілих (${n}) і розподілила: ${trSplit(split)}`],
  [R('owner-gated parametric transferFrom puller \\(CALLER==SLOAD check, no hard-coded address\\)'),
    () => 'параметричний стягувач transferFrom, доступний лише власнику (перевірка CALLER==SLOAD, без жорстко закодованої адреси)'],
  [R(`pulled token ${A} from victim ${A} to ${A}; spender: this EOA \\(via (\\S+)\\)`),
    (_, tok, v, to, via) => `стягнуто токен ${tok} з потерпілого ${v} на ${to}; spender — цей гаманець (EOA) (через ${via})`],
  [R(`EOA spender pulled ${A} from victim ${A} to ${A} \\(via (\\S+)\\)`),     // before 2026-12-01
    (_, tok, v, to, via) => `spender-гаманець (EOA) стягнув ${tok} з потерпілого ${v} на ${to} (через ${via})`],
  [R(`victim ${A} called increaseApproval with (\\S+) for this spender on ${A}, feeLimit (\\S+) TRX \\(spender code: (\\S+)\\)`),
    (_, v, amt, tok, fee, code) => `потерпілий ${v} викликав increaseApproval на ${amt} для цього spender у ${tok}, feeLimit ${fee} TRX (код spender: ${code})`],
  [R(`owner-collector contract pulled ${A} from ${A} to its caller/owner ${A} \\((\\S+)\\)`),
    (_, tok, from, to, k) => `контракт-збирач власника стягнув ${tok} з ${from} на свого викликача/власника ${to} (${k})`],
  [R(`outflow from hijacked account ${A} signed by this controller key([;:]) (.+)`),
    (_, acc, sep, rest) => `вихідний переказ із захопленого акаунта ${acc}, підписаний цим ключем-контролером${sep} ${rest.replace(/^tokens /, 'токени ')}`],
  [R(`account ${A} \\((\\d+) days old\\) changed its owner and active permission so that its own key is no longer enough; controller keys (.+?)(; without history: (.+))?`),
    (_, acc, d, keys, _w, nohist) => `акаунт ${acc} (вік ${d} дн.) змінив права owner і active так, що його власного ключа вже недостатньо; ключі-контролери ${keys}` + (nohist ? `; без історії: ${nohist}` : '')],
  [R(`sent (\\d+) wei of gas to ${A} \\(tx ${A}\\), which then approved flagged spender ${A} within (\\d+) min`),
    (_, w, to, tx, sp, m) => `надіслав ${w} wei на газ адресі ${to} (транзакція ${tx}), яка потім протягом ${m} хв надала дозвіл позначеному spender ${sp}`],
  [R('pulled tokens from (\\d+) approving wallet\\(s\\) in one tx'),
    (_, n) => `в одній транзакції стягнув токени з гаманців, що надали дозвіл (${n})`],
  [R(`${A} approved this Safe proxy \\(approval\\) on ${A}`),
    (_, w, tok) => `${w} надав дозвіл цьому Safe-проксі (approval) у ${tok}`],
  [R(`this Safe proxy pulled ${A} from ${A} to ${A}`),
    (_, tok, from, to) => `цей Safe-проксі стягнув ${tok} з ${from} на ${to}`],
  [R(`victim ${A} approved token ${A} with the (\\S+) kit amount \\(hard-coded approval value: kit fingerprint\\)`),
    (_, v, tok, k) => `потерпілий ${v} надав дозвіл на токен ${tok} на суму набору ${k} (жорстко закодована сума дозволу: відбиток набору)`],
  [R(`approval from victim ${A} \\(token ${A}\\) to a seed address`),
    (_, v, tok) => `дозвіл від потерпілого ${v} (токен ${tok}) адресі з початкового списку`],
  [R(`filled a Seaport order of ${A} for (\\d+) NFT\\(s\\) while the offerer received nothing \\(zero-price listing\\)`),
    (_, c, n) => `виконав ордер Seaport на ${c} (NFT: ${n}), за який продавець нічого не отримав (лістинг за нульовою ціною)`],
  [R(`deployed by ${A} in a tx that moved tokens of ${A} \\(deploy-and-drain in one tx\\)`),
    (_, by, v) => `розгорнуто адресою ${by} у транзакції, що перемістила токени ${v} (деплой і злив в одній транзакції)`],
  [R(`${A} set this EOA as operator for all its NFTs \\(tx ${A}\\); it then moved (\\d+) NFT\\(s\\) of that wallet`),
    (_, w, tx, n) => `${w} призначив цей гаманець (EOA) оператором усіх своїх NFT (транзакція ${tx}); потім той перемістив NFT цього гаманця (${n})`],
  [R(`victim ${A} paid (\\d+) wei \\(selector ${A}\\); (\\d+)% left to third addresses in the same tx \\((\\S+)\\)`),
    (_, v, w, sel, p, src) => `потерпілий ${v} заплатив ${w} wei (селектор ${sel}); ${p} % пішло третім адресам у тій самій транзакції (${src})`],
  [R(`tokens left ${A}, an address that has no code and never sent a tx, in a tx through this contract \\(code that existed only inside the tx: pre-computed address deployed, forwarded, destroyed\\)`),
    (_, a) => `токени пішли з ${a} — адреси без коду, що ніколи не надсилала транзакцій, — у транзакції через цей контракт (код існував лише в межах транзакції: передобчислену адресу розгорнуто, переслано, знищено)`],
  [R(`became owner of ${A} \\(ownership, tx ${A} signed by ${A}\\) and then moved tokens out of it \\(new owner nonce (\\d+)\\)`),
    (_, c, tx, by, n) => `став власником ${c} (ownership, транзакція ${tx}, підписав ${by}), а потім вивів із нього токени (nonce нового власника ${n})`],
  [R(`created inside the tx \\(by ${A}; check: (\\S+)\\) and in that tx used a permit of ${A} to move its tokens`),
    (_, by, chk, v) => `створено всередині транзакції (адресою ${by}; перевірка: ${chk}) і в тій самій транзакції використано permit ${v} для переміщення його токенів`],
  [R('kit selector fingerprint (\\S+)'), (_, k) => `відбиток селекторів набору ${k}`],
  [R('red-flag selectors (.+?); kit selector fingerprint (\\S+)(; .+)?'),
    (_, sels, k, rest) => `тривожні селектори ${sels}; відбиток селекторів набору ${k}` + (rest ? '; ' + trDetail(rest.slice(2)) : '')],
  [R('MS bait variant (\\S+)'), (_, v) => `варіант приманки MS ${v}`],
  [R('exact runtime of the kit public contract (\\S+)'), (_, k) => `точний runtime публічного контракту набору ${k}`],
  [R('Payout wallet of (\\d+) flagged drainers: ([^;]+?)(; deposit address at a custodial service(?: \\((.+)\\))?: a request to the service identifies the account)?(; payment address of an energy-rental service: the service owner received the payouts)?'),
    (_, n, parts, cust, svc, energy) => `гаманець виплат позначених дрейнерів (${n}): ${trRoles(parts)}` +
      (cust ? `; депозитна адреса в кастодіальному сервісі${svc ? ` (${svc})` : ''}: запит до сервісу ідентифікує акаунт` : '') +
      (energy ? '; адреса оплати сервісу оренди енергії: виплати отримав власник сервісу' : '')],
]

const ROLE_UK: Record<string, string> = { affiliate: 'афіліат', operator: 'оператор', collector: 'збирач', split: 'частка розподілу',
  customer: 'клієнт', receiver: 'отримувач', 'kit fee': 'комісія набору', 'kit wallet': 'гаманець набору', funder: 'фінансувальник' }
const trRoles = (s: string) => s.split(' / ').map(p => p.replace(/^(.+) (\d+)$/, (_m, r: string, n: string) => `${ROLE_UK[r] || r} ${n}`)).join(' / ')

const trSplit = (s: string) => s.replace(/\((affiliate|operator|customer|collector)\)/g, (_m, r: string) =>
  '(' + ({ affiliate: 'афіліат', operator: 'оператор', customer: 'клієнт', collector: 'збирач' } as Record<string, string>)[r] + ')')

/** evidence detail in the current language; JSON-shaped and unknown details stay as data.json has them */
export function trDetail(s: string): string {
  if (getLang() !== 'uk' || !s || s[0] === '{') return s
  for (const [re, f] of DETAIL_UK) {
    const m = re.exec(s)
    if (m) return f(...m)
  }
  return s
}
