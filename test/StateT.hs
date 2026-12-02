-- | A state over another monad, for the tests that walk a value through
-- steps in 'IO' or in a QuickCheck 'Test.QuickCheck.Gen': the few functions
-- of @Control.Monad.State.Strict@ that they use, written out so that the
-- package needs neither mtl nor transformers.
module StateT
  ( StateT (..),
    evalStateT,
    get,
    gets,
    put,
    modify,
    modify',
    state,
    lift,
  )
where

import Control.Monad (ap, liftM)

-- | A step that reads and writes a state of type @s@ in the monad @m@.
newtype StateT s m a = StateT {runStateT :: s -> m (a, s)}

instance (Monad m) => Functor (StateT s m) where
  fmap = liftM

instance (Monad m) => Applicative (StateT s m) where
  pure a = StateT (\s -> return (a, s))
  (<*>) = ap

instance (Monad m) => Monad (StateT s m) where
  StateT f >>= k = StateT $ \s -> do
    (a, s') <- f s
    runStateT (k a) s'

-- | Run the steps from a state, and keep their result.
evalStateT :: (Monad m) => StateT s m a -> s -> m a
evalStateT m s = fst <$> runStateT m s

-- | The state.
get :: (Monad m) => StateT s m s
get = StateT (\s -> return (s, s))

-- | A part of the state.
gets :: (Monad m) => (s -> a) -> StateT s m a
gets f = StateT (\s -> return (f s, s))

-- | Replace the state.
put :: (Monad m) => s -> StateT s m ()
put s = StateT (\_ -> return ((), s))

-- | Change the state.
modify :: (Monad m) => (s -> s) -> StateT s m ()
modify f = StateT (\s -> return ((), f s))

-- | Change the state, forcing the new one.
modify' :: (Monad m) => (s -> s) -> StateT s m ()
modify' f = StateT (\s -> let s' = f s in s' `seq` return ((), s'))

-- | A step of a pure function of the state.
state :: (Monad m) => (s -> (a, s)) -> StateT s m a
state f = StateT (return . f)

-- | A step of the monad below, which leaves the state alone.
lift :: (Monad m) => m a -> StateT s m a
lift m = StateT (\s -> (\a -> (a, s)) <$> m)
