{-# LANGUAGE LambdaCase #-}

-- | Tests of a cost by the bytes that a computation allocates, and not by the
-- time it takes: a count of the runtime system, the same on a fast computer
-- and on a slow or busy one.
--
-- A claim of the form "this takes time by the size, and not by its square"
-- is tested at two sizes: the work at the small size is counted whole, and
-- the work at the large size may allocate a given factor of that. A claim of
-- the form "this refuses a huge input at once" is the same test with a small
-- factor and inputs far apart: the work does not grow with the input. Code
-- that does the wrong amount of work is stopped by the runtime system as soon
-- as it passes the bound (an allocation limit), so it fails at once instead
-- of running for minutes.
--
-- What the work starts from must be in normal form before it is counted, or
-- the count holds the building of the input: 'growsAtMost' forces both
-- inputs first.
module Haskoin.Cost
  ( allocationWithin,
    growsAtMost,
  )
where

import Control.Concurrent (forkFinally)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.DeepSeq (NFData, force, rnf)
import Control.Exception (AllocationLimitExceeded (..), evaluate, mask, throwIO, try)
import Data.Int (Int64)
import System.Mem (disableAllocationLimit, enableAllocationLimit, getAllocationCounter, setAllocationCounter)
import Test.Hspec (Expectation, expectationFailure)

-- | The value in normal form and the bytes that computing it allocated, when
-- that is at most the limit; nothing when it allocates more, at which point
-- the computation is stopped. The value is computed on a thread of its own,
-- whose allocation counter counts it alone.
allocationWithin :: (NFData a) => Int64 -> a -> IO (Maybe (a, Int64))
allocationWithin limit value = do
  box <- newEmptyMVar
  -- The allocation limit is an asynchronous exception: masked, it cannot
  -- come between the end of the work and the end of the limit.
  _ <- forkFinally (mask $ \restore -> measure restore) (putMVar box)
  takeMVar box >>= either throwIO return
  where
    measure restore = do
      setAllocationCounter limit
      enableAllocationLimit
      done <- try (restore (evaluate (force value)))
      left <- getAllocationCounter
      disableAllocationLimit
      return $ case done of
        Left AllocationLimitExceeded -> Nothing
        Right v -> Just (v, limit - left)

-- | Expect the work of the large input to give its answer while it allocates
-- at most the factor times the bytes of the work of the small input, and
-- each work to give its answer. The arguments are the factor, the work, and
-- the small and the large input, each with the answer the work must give.
growsAtMost ::
  (NFData a, NFData b, Eq b, Show b) =>
  Int64 ->
  (a -> b) ->
  (a, b) ->
  (a, b) ->
  Expectation
growsAtMost factor work (small, smallAnswer) (large, largeAnswer) = do
  _ <- evaluate (rnf small)
  _ <- evaluate (rnf large)
  allocationWithin maxBound (work small) >>= \case
    Nothing -> expectationFailure "the work of the small input passed every bound"
    Just (answer, bytes)
      | answer /= smallAnswer -> answer `gives` smallAnswer
      | otherwise ->
          allocationWithin (factor * max 1 bytes) (work large) >>= \case
            Nothing ->
              expectationFailure $
                unwords
                  [ "the work of the large input allocated more than",
                    show factor,
                    "times the",
                    show bytes,
                    "bytes of the work of the small input"
                  ]
            Just (answer', _) -> answer' `gives` largeAnswer
  where
    gives got expected
      | got == expected = return ()
      | otherwise = expectationFailure ("the work gave " <> show got <> ", and not " <> show expected)
