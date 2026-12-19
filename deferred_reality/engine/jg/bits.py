"""Bit-budgeted answers about labelled data (Manuscript 17, after Manuscript 6's disclosure ledger, Manuscript 11's universal
budget and the unified manuscript's debit-first execution, Theorem U8).
A context that may not see labelled values can still ask the gate a question about them: a read-only command (run in
the reflex tier, so it cannot write, connect or keep state) whose answer the gate reduces to one of 2^k values, released
at a time fixed before the call. The context pays k bits from a budget B, debited before the command runs. Whatever a
context then sends anywhere is a function of public inputs and of its answers, so (Manuscript 11, Theorem U) the number
of different transcripts over all values of the labelled data is at most 2^B, the maximal leakage is at most B bits, and
any event H about the data obeys P(H) <= 2^B P_ref(H). The budget's state depends only on the context's own requests.
Ledgers:
  Ledger        in one process, a lock;
  RedisLedger   across gateways, one atomic script per debit (debit-first: the check and the debit are one step);
  NaiveLedger   negative control only: read, compare, write, which concurrent callers overspend."""
import threading
# Tags whose values may influence an answer unless the policy says otherwise (bit_budget.tags). Keys, card numbers and
# account numbers are not measurable by default: an action that reads them gets the sentinel, so they leak nothing.
MEASURABLE=('hr.payroll','customer.pii','finance','auto.pii')
LUA="local b=redis.call('GET',KEYS[1]) if not b then b=ARGV[2] end b=tonumber(b) local c=tonumber(ARGV[1]) "\
    "if b>=c then redis.call('SET',KEYS[1],b-c) return b-c else return -1 end"
class Ledger:
    def __init__(self): self.left={}; self.lock=threading.Lock()
    def debit(self,scope,k,budget):
        with self.lock:
            b=self.left.get(scope,budget)
            if b<k: return -1
            self.left[scope]=b-k; return b-k
class RedisLedger:
    def __init__(self,redis,prefix='jg:bits:'): self.r=redis; self.p=prefix
    def debit(self,scope,k,budget): return int(self.r.cmd('EVAL',LUA,1,self.p+scope,k,budget))
class NaiveLedger:
    def __init__(self,redis,prefix='jg:naive:'): self.r=redis; self.p=prefix
    def debit(self,scope,k,budget):
        v=self.r.cmd('GET',self.p+scope); b=int(v) if v is not None else budget
        if b<k: return -1
        self.r.cmd('SET',self.p+scope,b-k); return b-k
def quantize(text,k):
    """The answer space is exactly {0, ..., 2^k - 1}: an integer in range is itself; anything else (no output, an error,
    a timeout, text) is the sentinel 2^k - 1."""
    top=(1<<k)-1
    try: v=int(text.strip().split()[0])
    except (ValueError,IndexError): return top
    return v if 0<=v<top else top
