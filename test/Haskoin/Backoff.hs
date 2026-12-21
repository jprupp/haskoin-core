-- | The backoff of the tests, in place of an event that does not exist. A
-- test waits for events; where the program it talks to gives none, the test
-- checks the condition again after each wait of this schedule, and the wait
-- is never what decides the verdict. Every wait of the tests other than a
-- backstop is in this module, the one place a check of the test code lets a
-- delay be.
module Haskoin.Backoff (backoffWaits) where

-- | The waits of a backoff, in microseconds: 50 ms, doubling to a cap of
-- 400 ms, until they add up to more than 30 s, a backstop.
backoffWaits :: [Int]
backoffWaits = [50000, 100000, 200000] <> replicate 80 400000
