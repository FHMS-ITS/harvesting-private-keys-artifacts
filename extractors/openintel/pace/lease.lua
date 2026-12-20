local key = KEYS[1]
local want = tonumber(ARGV[1])

local t = redis.call('TIME')
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000.0

local rate = redis.call('HGET', key, 'rate')
local max_burst = redis.call('HGET', key, 'max_burst')
if rate == false and max_burst == false then
  return {'UNSEEDED', 0, '0'}
end
rate = tonumber(rate)
max_burst = tonumber(max_burst)
local function bad(x) return x == nil or x ~= x or x <= 0 or x == math.huge end
if bad(rate) or bad(max_burst) then
  return {'MISCONFIGURED', 0, '0'}
end

local tokens = redis.call('HGET', key, 'tokens')
local last = redis.call('HGET', key, 'last_refill_ts')
if tokens == false or last == false then
  tokens = 0
  last = now
else
  tokens = tonumber(tokens)
  last = tonumber(last)
end

local elapsed = now - last
if elapsed < 0 then elapsed = 0 end
tokens = math.min(max_burst, tokens + rate * elapsed)
local granted = math.floor(math.min(want, tokens))
tokens = tokens - granted
redis.call('HSET', key, 'tokens', tokens, 'last_refill_ts', now)
return {'OK', granted, tostring(rate)}
