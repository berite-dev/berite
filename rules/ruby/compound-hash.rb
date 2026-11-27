# Test cases for berite.ruby.compound-hash (opengrep --test). AGPL-3.0, see LICENSE.
class XorPoint
  # ruleid: berite.ruby.compound-hash
  def hash
    @x.hash ^ @y.hash ^ @z.hash
  end
end

class SumPoint
  attr_reader :x, :y

  # ruleid: berite.ruby.compound-hash
  def hash
    x + y * 31
  end
end

class RunningPoint
  # ruleid: berite.ruby.compound-hash
  def hash
    h = 17
    h = h * 31 + @x.hash
    h | @y.hash
  end
end

class ArrayPoint
  # ok: berite.ruby.compound-hash
  def hash
    [@x, @y].hash
  end
end

class OneField
  # ok: berite.ruby.compound-hash
  def hash
    @id.hash
  end
end

class Joined
  # ok: berite.ruby.compound-hash
  def hash
    [self.class, name + "/" + version].hash
  end
end

class Digest
  # ok: berite.ruby.compound-hash
  def hash(data)
    @seed ^ data.sum
  end
end

class Total
  # ok: berite.ruby.compound-hash
  def total
    @a.hash ^ @b.hash
  end
end
