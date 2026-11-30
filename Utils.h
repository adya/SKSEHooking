#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <type_traits>

namespace stl
{
	/// Returns the object that holds the field at a_field as its a_member, or nullptr if a_field is null:
	///
	/// struct Container { Field field; };
	///
	/// void thunk(Field* a_field) {
	///     Container* container = stl::container_of(a_field, &Container::field);
	/// }
	///
	/// The result is const if the field is. a_field must really be that member of a Container, nothing checks it.
	template <class Container, class Member, class Field>
		requires std::is_same_v<std::remove_const_t<Field>, Member>
	auto* container_of(Field* a_field, Member Container::*a_member)
	{
		using Result = std::conditional_t<std::is_const_v<Field>, const Container, Container>;

		if (!a_field) {
			return static_cast<Result*>(nullptr);
		}

		// A member pointer can't be turned into an offset directly, so it's measured on a buffer of the same size.
		alignas(Container) std::byte buffer[sizeof(Container)];
		const auto                   probe = reinterpret_cast<Container*>(buffer);
		const auto                   offset = reinterpret_cast<std::uintptr_t>(std::addressof(probe->*a_member)) - reinterpret_cast<std::uintptr_t>(probe);

		return reinterpret_cast<Result*>(reinterpret_cast<std::uintptr_t>(a_field) - offset);
	}

	/// Returns the object that holds a_field as its a_member:
	///
	/// struct Container { Field field; };
	///
	/// void thunk(Field& a_field) {
	///     Container& container = stl::container_of(a_field, &Container::field);
	/// }
	///
	/// The result is const if the field is. a_field must really be that member of a Container, nothing checks it,
	/// so a copy of the member gives a wrong address. A member that is itself a pointer has to be passed by its address,
	/// otherwise the pointer stored in it, which says nothing about the container, would be accepted too.
	template <class Container, class Member, class Field>
		requires std::is_same_v<std::remove_const_t<Field>, Member> && (!std::is_pointer_v<Member>)
	auto& container_of(Field& a_field, Member Container::*a_member)
	{
		return *container_of(std::addressof(a_field), a_member);
	}
}
